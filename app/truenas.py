"""Read-only TrueNAS middleware client used to label traffic with shares, users and apps."""

import ipaddress
import itertools
import json
import logging
import re
import ssl
import time
from dataclasses import dataclass, field
from urllib.parse import urlsplit, urlunsplit

import websocket

log = logging.getLogger("truenas")

IPV4 = re.compile(r"(?<![\d.])(\d{1,3}(?:\.\d{1,3}){3})(?![\d.])")
SECRET_KEY = re.compile(r"key|secret|pass|token|cert|private|cred", re.I)
SMB_PATH = re.compile(r"\((/[^()]*)\)$")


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
        self.endpoint = None
        self.calls = {}  # "method params" -> result summary, for the Diagnostics page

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
            self.endpoint = url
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

    @property
    def connected(self):
        return self._ws is not None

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
                raise TrueNASError(f"{method}: {error_text(message['error'])}")
            return message.get("result")

    def try_call(self, method, params=None):
        name = " ".join([method, *map(str, params or [])])
        started = time.monotonic()
        try:
            result = self.call(method, params)
        except TrueNASError as exc:
            log.debug("%s unavailable: %s", method, exc)
            self.calls[name] = {"ok": False, "error": str(exc)[:500], "at": int(time.time()),
                                "ms": round((time.monotonic() - started) * 1000)}
            return None
        self.calls[name] = {
            "ok": True, "error": None, "at": int(time.time()), "ms": round((time.monotonic() - started) * 1000),
            "count": len(result) if isinstance(result, (list, dict)) else None,
            "sample": sample(result),
        }
        return result


def error_text(error):
    """A JSON-RPC error as one short line, such as "Not authorized (EACCES)", without the server's stack trace."""
    if not isinstance(error, dict):
        return str(error)
    data = error.get("data") if isinstance(error.get("data"), dict) else {}
    reason = str(data.get("reason") or error.get("message") or error)
    errname = data.get("errname")
    reason = re.sub(r"^\[[A-Z]+\]\s*", "", reason).strip()
    return f"{reason} ({errname})" if errname else reason


def _scrub(value):
    if isinstance(value, dict):
        return {k: ("(hidden)" if SECRET_KEY.search(str(k)) else _scrub(v)) for k, v in list(value.items())[:40]}
    if isinstance(value, list):
        return [_scrub(v) for v in value[:5]]
    if isinstance(value, str) and len(value) > 200:
        return value[:200] + "…"
    return value


def sample(result):
    """The first item of an API result with secret-looking fields hidden, for troubleshooting."""
    first = result
    if isinstance(result, list):
        first = result[0] if result else None
    elif isinstance(result, dict) and result and all(isinstance(v, dict) for v in result.values()):
        first = next(iter(result.values()))
    return _scrub(first)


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


def entry_path(kind, detail):
    """The filesystem path in a context entry's detail, if it has one."""
    if kind == "smb":
        match = SMB_PATH.search(detail or "")
        return match.group(1) if match else None
    if kind == "nfs" and (detail or "").startswith("NFSv3 /"):
        return detail[len("NFSv3 "):]
    return None


def parse_nfs_exports(shares):
    paths = []
    for share in _as_list(shares):
        if not isinstance(share, dict) or share.get("enabled") is False:
            continue
        if isinstance(share.get("path"), str) and share["path"]:
            paths.append(share["path"])
        paths.extend(p for p in share.get("paths") or [] if isinstance(p, str))
    return paths


@dataclass
class Context:
    entries: list = field(default_factory=list)
    app_ports: dict = field(default_factory=dict)
    hostname: str | None = None
    nfs_exports: list = field(default_factory=list)
    app_resolver: "AppResolver" = field(default_factory=lambda: AppResolver())

    @property
    def sessions(self):
        """[(peer_ip, kind, path or None)] for file-share sessions."""
        return [(ip, kind, entry_path(kind, detail)) for ip, kind, detail, _ in self.entries if kind in ("smb", "nfs")]


SUBNET_KEYS = {"subnet", "Subnet"}
IP_KEYS = {"IPAddress", "ip_address", "GlobalIPv6Address", "ipv4_address", "ipv6_address"}


def _walk(value, found):
    """Collects container subnets and addresses anywhere inside an app's workload description."""
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(item, str) and item:
                if key in SUBNET_KEYS:
                    found[0].add(item)
                elif key in IP_KEYS:
                    found[1].add(item.split("/", 1)[0])
            else:
                _walk(item, found)
    elif isinstance(value, list):
        for item in value:
            _walk(item, found)


def parse_app_networks(apps):
    """Returns (subnets, addresses): [(ip_network, app)] and {container_ip: app} from app.query.

    TrueNAS gives each app its own Docker network. A subnet listed by more than one app (a shared
    network) can't identify an app on its own, so it's left out; exact container addresses still are.
    """
    subnet_apps, addresses = {}, {}
    for app in _as_list(apps):
        if not isinstance(app, dict):
            continue
        name = _first(app, "name", "id")
        if not name:
            continue
        found = (set(), set())
        _walk(app.get("active_workloads") or {}, found)
        for subnet in found[0]:
            try:
                net = ipaddress.ip_network(subnet, strict=False)
            except ValueError:
                continue
            subnet_apps.setdefault(net, set()).add(name)
        for ip in found[1]:
            try:
                addresses[str(ipaddress.ip_address(ip))] = name
            except ValueError:
                continue
    subnets = [(net, next(iter(names))) for net, names in subnet_apps.items() if len(names) == 1]
    subnets.sort(key=lambda item: item[0].prefixlen, reverse=True)
    return subnets, addresses


class AppResolver:
    """Maps a container address to the app it belongs to."""

    def __init__(self, subnets=(), addresses=None):
        self.subnets = list(subnets)
        self.addresses = dict(addresses or {})

    def __len__(self):
        return len(set(self.addresses.values()) | {name for _, name in self.subnets})

    def app_for(self, ip):
        if not ip:
            return None
        if ip in self.addresses:
            return self.addresses[ip]
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        for net, name in self.subnets:
            if addr.version == net.version and addr in net:
                return name
        return None


def fetch_context(client):
    if not client.connected:
        client.connect()  # raises, so an unreachable API or a rejected key is reported instead of hidden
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
    apps = client.try_call("app.query")
    app_ports = parse_app_ports(apps)
    app_resolver = AppResolver(*parse_app_networks(apps))
    info = client.try_call("system.info") or {}
    nfs_exports = parse_nfs_exports(client.try_call("sharing.nfs.query"))
    return Context(entries, app_ports, info.get("hostname"), nfs_exports, app_resolver)
