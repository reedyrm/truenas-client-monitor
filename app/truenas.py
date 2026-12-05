"""Read-only TrueNAS middleware client used to label traffic with shares, users and apps."""

import ipaddress
import itertools
import json
import logging
import re
import ssl
from urllib.parse import urlsplit, urlunsplit

import websocket

log = logging.getLogger("truenas")

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")


class TrueNASError(Exception):
    pass


def extract_ip(value):
    if not isinstance(value, str) or not value:
        return None
    text = value.strip()
    for prefix in ("ipv4:", "ipv6:"):
        if text.startswith(prefix):
            text = text[len(prefix):]
    candidates = [text, text.strip("[]")]
    if text.startswith("[") and "]" in text:
        candidates.append(text[1:text.index("]")])
    if text.count(":") == 1:
        candidates.append(text.split(":", 1)[0])
    for candidate in candidates:
        try:
            ip = ipaddress.ip_address(candidate.split("%", 1)[0])
            if ip.version == 6 and ip.ipv4_mapped:
                return str(ip.ipv4_mapped)
            return str(ip)
        except ValueError:
            continue
    match = IPV4.search(text)
    return match.group(1) if match else None


def _first(d, *keys):
    for key in keys:
        value = d.get(key)
        if value not in (None, ""):
            return value
    return None


def _as_list(value):
    if isinstance(value, list):
        return value
    if isinstance(value, dict):
        return list(value.values())
    return []


class Client:
    def __init__(self, url, api_key, verify_tls=False):
        self.url = url
        self.api_key = api_key
        self.verify_tls = verify_tls
        self._ws = None
        self._legacy = False
        self._ids = itertools.count(1)

    def _sslopt(self):
        if self.verify_tls:
            return {}
        return {"cert_reqs": ssl.CERT_NONE, "check_hostname": False}

    def _legacy_url(self):
        parts = urlsplit(self.url)
        return urlunsplit((parts.scheme, parts.netloc, "/websocket", "", ""))

    def connect(self):
        self.close()
        urls = [(self.url, self.url.rstrip("/").endswith("/websocket"))]
        if not urls[0][1]:
            urls.append((self._legacy_url(), True))
        last_error = None
        for url, legacy in urls:
            try:
                ws = websocket.create_connection(url, sslopt=self._sslopt(), timeout=20)
            except Exception as exc:
                last_error = exc
                continue
            self._ws, self._legacy = ws, legacy
            if legacy:
                self._send({"msg": "connect", "version": "1", "support": ["1"]})
                reply = self._recv()
                if reply.get("msg") != "connected":
                    raise TrueNASError(f"legacy handshake failed: {reply}")
            if not self.call("auth.login_with_api_key", [self.api_key]):
                self.close()
                raise TrueNASError("API key was rejected")
            log.info("connected to TrueNAS API at %s", url)
            return
        raise TrueNASError(f"could not reach TrueNAS API: {last_error}")

    def close(self):
        if self._ws:
            try:
                self._ws.close()
            except Exception as exc:
                log.debug("error closing API connection: %s", exc)
        self._ws = None

    def _send(self, payload):
        self._ws.send(json.dumps(payload))

    def _recv(self):
        return json.loads(self._ws.recv())

    def call(self, method, params=None):
        if not self._ws:
            self.connect()
        call_id = next(self._ids)
        if self._legacy:
            self._send({"id": str(call_id), "msg": "method", "method": method, "params": params or []})
        else:
            self._send({"jsonrpc": "2.0", "id": call_id, "method": method, "params": params or []})
        while True:
            message = self._recv()
            if str(message.get("id")) != str(call_id):
                continue
            if message.get("error"):
                raise TrueNASError(f"{method}: {message['error']}")
            return message.get("result")

    def try_call(self, method, params=None):
        try:
            return self.call(method, params)
        except TrueNASError as exc:
            log.debug("%s unavailable: %s", method, exc)
            return None


def parse_smb(sessions, shares, share_paths):
    sessions_by_id = {}
    for s in _as_list(sessions):
        if isinstance(s, dict):
            sessions_by_id[str(_first(s, "session_id", "sessionid"))] = s
    entries, seen_sessions = [], set()
    for t in _as_list(shares):
        if not isinstance(t, dict):
            continue
        sid = str(_first(t, "session_id", "sessionid"))
        session = sessions_by_id.get(sid, {})
        ip = extract_ip(_first(t, "machine", "remote_machine")) or extract_ip(
            _first(session, "remote_machine", "hostname")
        )
        share = _first(t, "service", "share")
        if not ip or not share or share == "IPC$":
            continue
        path = share_paths.get(share)
        detail = f"{share} ({path})" if path else share
        entries.append((ip, "smb", detail, _first(session, "username", "user") or ""))
        seen_sessions.add(sid)
    for sid, s in sessions_by_id.items():
        if sid in seen_sessions:
            continue
        ip = extract_ip(_first(s, "remote_machine", "hostname"))
        if ip:
            entries.append((ip, "smb", "(connected, no share open)", _first(s, "username", "user") or ""))
    return entries


def parse_nfs(nfs3, nfs4):
    entries = []
    for item in _as_list(nfs3):
        if isinstance(item, str):
            ip_part, _, path = item.partition(":")
            ip = extract_ip(ip_part)
            if ip:
                entries.append((ip, "nfs", f"NFSv3 {path}".strip(), ""))
        elif isinstance(item, dict):
            ip = extract_ip(_first(item, "ip", "address", "client", "hostname"))
            if ip:
                entries.append((ip, "nfs", f"NFSv3 {_first(item, 'export', 'path') or ''}".strip(), ""))
    for item in _as_list(nfs4):
        if not isinstance(item, dict):
            continue
        info = item.get("info") if isinstance(item.get("info"), dict) else item
        ip = extract_ip(_first(info, "address", "callback address", "ip", "client"))
        if ip:
            name = _first(info, "name", "Name") or ""
            entries.append((ip, "nfs", "NFSv4", str(name)[:80]))
    return entries


def parse_iscsi(sessions):
    entries = []
    for s in _as_list(sessions):
        if not isinstance(s, dict):
            continue
        ip = extract_ip(_first(s, "initiator_addr", "initiator_address", "address"))
        target = _first(s, "target_alias", "target")
        if ip:
            entries.append((ip, "iscsi", str(target or "target"), str(_first(s, "initiator") or "")))
    return entries


def parse_app_ports(apps):
    ports = {}
    for app in _as_list(apps):
        if not isinstance(app, dict):
            continue
        name = _first(app, "name", "id")
        workloads = app.get("active_workloads") or {}
        for used in workloads.get("used_ports") or []:
            proto = str(used.get("protocol") or "tcp").lower()
            for host in used.get("host_ports") or []:
                port = host.get("host_port") if isinstance(host, dict) else host
                if isinstance(port, int) or (isinstance(port, str) and port.isdigit()):
                    ports[(proto, int(port))] = name
    return ports


def fetch_context(client):
    """Returns (context_entries, app_ports, hostname)."""
    share_paths = {
        s.get("name"): s.get("path")
        for s in _as_list(client.try_call("sharing.smb.query"))
        if isinstance(s, dict)
    }
    entries = parse_smb(
        client.try_call("smb.status", ["SESSIONS"]),
        client.try_call("smb.status", ["SHARES"]),
        share_paths,
    )
    entries += parse_nfs(client.try_call("nfs.get_nfs3_clients"), client.try_call("nfs.get_nfs4_clients"))
    entries += parse_iscsi(client.try_call("iscsi.global.sessions"))
    app_ports = parse_app_ports(client.try_call("app.query"))
    info = client.try_call("system.info") or {}
    return entries, app_ports, info.get("hostname")
