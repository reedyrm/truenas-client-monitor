"""Self-checks for the Diagnostics page: what works on this NAS, what doesn't, and how to fix it."""

import collections
import ipaddress
import json
import logging
import os
import re
import shutil
import time

from . import collector, config, db, exposure
from .lookups import lookups

API_METHODS = [
    ("smb.status SESSIONS", "SMB sessions (who is connected)"),
    ("smb.status SHARES", "SMB open shares (which share each client uses)"),
    ("audit.query SMB", "SMB sign-ins from the audit log (used when smb.status is refused)"),
    ("sharing.smb.query", "SMB share paths (maps shares to datasets)"),
    ("nfs.get_nfs3_clients", "NFSv3 clients"),
    ("nfs.get_nfs4_clients", "NFSv4 clients"),
    ("sharing.nfs.query", "NFS exports (maps NFSv4 clients to datasets)"),
    ("iscsi.global.sessions", "iSCSI sessions"),
    ("app.query", "Installed apps, their ports and container networks"),
    ("system.info", "NAS name"),
]

IPV4 = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")
IPV6 = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{0,4}:){2,7}[0-9a-fA-F]{0,4}(?![\w:])")
MAC = re.compile(r"(?<![\w:])(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}(?![\w:])")


class RecentLog(logging.Handler):
    """Keeps the last warnings and errors in memory so the Diagnostics page can show them."""

    def __init__(self, size=50):
        super().__init__(level=logging.WARNING)
        self.records = collections.deque(maxlen=size)

    def emit(self, record):
        try:
            self.records.append({"at": int(record.created), "level": record.levelname,
                                 "source": record.name, "message": record.getMessage()[:500]})
        except Exception:
            self.handleError(record)


recent_log = RecentLog()


def _check(name, status, detail, hint=None, data=None):
    return {"name": name, "status": status, "detail": detail, "hint": hint, "data": data}


def _collector_checks(snap):
    checks = []
    acct = snap["conntrack_acct"]
    if acct is True:
        checks.append(_check("Connection accounting", "ok", "net.netfilter.nf_conntrack_acct is 1."))
    elif acct is False:
        checks.append(_check("Connection accounting", "warn", "net.netfilter.nf_conntrack_acct is 0, so only TCP to the NAS is counted.",
                             "System → Advanced Settings → Sysctl → add net.netfilter.nf_conntrack_acct = 1. "
                             "The app switches to full coverage by itself."))
    else:
        checks.append(_check("Connection accounting", "warn", "Couldn't read /proc/sys/net/netfilter/nf_conntrack_acct.",
                             "Connection tracking may not be loaded. It is once Apps are set up on the NAS."))

    tools = {name: bool(shutil.which(name)) for name in ("conntrack", "ss", "ip")}
    missing = [n for n, ok in tools.items() if not ok]
    checks.append(_check("Command-line tools", "fail" if missing else "ok",
                         f"Missing: {', '.join(missing)}" if missing else "conntrack, ss and ip are installed.",
                         "Use the published image, which includes them." if missing else None))

    age = time.time() - snap["last_poll"] if snap["last_poll"] else None
    if snap["collector_error"]:
        status, detail = "fail", f"Last poll failed: {snap['collector_error']}"
    elif age is None:
        status, detail = "warn", "No poll has finished yet."
    elif age > max(120, config.POLL_INTERVAL * 6):
        status, detail = "warn", f"The last successful poll was {int(age)} seconds ago."
    else:
        status, detail = "ok", f"Polling every {config.POLL_INTERVAL}s with {snap['collector']}. Last poll {int(age)}s ago."
    hint = None
    if status != "ok" and snap["collector_error"] and "Operation not permitted" in snap["collector_error"]:
        hint = "The container needs the NET_ADMIN capability (cap_add: NET_ADMIN in the compose file)."
    checks.append(_check("Traffic collector", status, detail, hint,
                         {"mode": snap["collector"], "connections_seen_last_poll": collector.state.flows_seen,
                          "neighbours_in_arp_table": collector.state.neighbors}))

    nets = collector.state.nets
    if nets is None:
        checks.append(_check("NAS addresses", "warn", "Not read yet."))
    else:
        local = sorted(nets.local_ips)
        status = "ok" if local else "fail"
        checks.append(_check("NAS addresses", status,
                             f"{len(local)} local address(es); {len(nets.internal_nets)} container network(s) ignored."
                             if local else "No addresses found, so traffic can't be classified.",
                             None if local else "The container must use host networking (network_mode: host).",
                             {"local_ips": local, "ignored_networks": [str(n) for n in nets.internal_nets]}))
    return checks


def _api_checks(snap):
    if not config.TRUENAS_API_KEY:
        return [_check("TrueNAS API", "off", "No API key, so share, user and app labels are off.",
                       "Set TRUENAS_API_KEY to a key for a read-only admin user. See the README.")]
    client = collector.state.client
    if snap["api_status"] == "connected":
        head = _check("TrueNAS API", "ok", f"Connected to {client.endpoint if client else config.TRUENAS_URL}.")
    else:
        hint = None
        error = snap["api_error"] or ""
        if "rejected" in error:
            hint = "The API key was refused. Check it wasn't revoked or expired, and that it was pasted in full."
        elif "reach" in error:
            hint = "Check TRUENAS_URL. With host networking the default wss://127.0.0.1/api/current should work."
        head = _check("TrueNAS API", "fail" if snap["api_status"] == "error" else "warn",
                      error or snap["api_status"], hint)
    checks = [head]
    calls = dict(client.calls) if client else {}
    nas_version = str(((calls.get("system.info") or {}).get("sample") or {}).get("version") or "")
    for method, purpose in API_METHODS:
        call = calls.get(method)
        if method == "audit.query SMB" and not call:
            if not config.AUDIT_LOG:
                checks.append(_check(method, "off", f"{purpose}: turned off (AUDIT_LOG=false)."))
            elif (calls.get("smb.status SESSIONS") or {}).get("ok"):
                checks.append(_check(method, "off", f"{purpose}: not needed, smb.status works."))
            else:
                checks.append(_check(method, "warn", f"{purpose}: not called yet."))
        elif not call:
            checks.append(_check(method, "warn", f"{purpose}: not called yet."))
        elif call["ok"]:
            count = f"{call['count']} item(s)" if call.get("count") is not None else "returned a value"
            checks.append(_check(method, "ok", f"{purpose}: {count} in {call['ms']} ms.",
                                 data={"sample": call.get("sample")}))
        else:
            hint = None
            if "ENOMETHOD" in call["error"] or "not found" in call["error"].lower():
                hint = "This TrueNAS version doesn't have this method. Labels it provides will be missing."
            elif method.startswith("smb.status") and "EACCES" in call["error"]:
                audit = calls.get("audit.query SMB") or {}
                if audit.get("ok"):
                    checks.append(_check(method, "warn", f"{purpose}: {call['error']}", smb_status_hint(
                        nas_version, audit=True)))
                    continue
                hint = smb_status_hint(nas_version)
            elif "EPERM" in call["error"] or "permission" in call["error"].lower() or "not authorized" in call["error"].lower():
                hint = "The API user lacks a read role for this. Give it the Read-Only Admin role."
            checks.append(_check(method, "fail", f"{purpose}: {call['error']}", hint))
    return checks


def smb_status_hint(nas_version, audit=False):
    """TrueNAS 25.10 made smb.status internal, so only a full admin can call it; earlier versions allow Read-Only Admin."""
    shown = f" ({nas_version})" if nas_version else ""
    if audit:
        return (f"This TrueNAS version{shown} lets only full admins read SMB sessions, so user names come from "
                "the audit log instead. Shares appear only for shares with audit logging turned on (edit the "
                "share, Advanced Options, Audit Logging).")
    return (f"This TrueNAS version{shown} lets only full admins read SMB sessions; Read-Only Admin isn't enough "
            "(TrueNAS 25.10 made smb.status internal). SMB clients and their traffic still show up, but without "
            "their user name or share, and their dataset activity is listed as not attributed. A full-admin API key would restore them, but it can change "
            "anything on the NAS, so keeping the read-only key is safer.")


def _app_check(snap):
    if not config.TRUENAS_API_KEY:
        return _check("App identification", "off", "Needs the TrueNAS API key.")
    resolver = collector.state.app_resolver
    if snap["api_status"] != "connected":
        return _check("App identification", "warn", "Waiting for the TrueNAS API.")
    if len(resolver):
        names = sorted(set(resolver.addresses.values()) | {n for _, n in resolver.subnets})
        return _check("App identification", "ok",
                      f"{len(names)} app(s) identified by their container network: {', '.join(names[:12])}"
                      + ("…" if len(names) > 12 else "") + ".",
                      data={"subnets": {str(net): name for net, name in resolver.subnets},
                            "container_addresses": resolver.addresses})
    if snap["apps_mapped"]:
        return _check("App identification", "warn",
                      "TrueNAS lists apps but not their container networks, so traffic apps start themselves "
                      "(downloads, uploads, sync) shows as the NAS. Traffic to app ports is still labelled.",
                      "Send the app.query sample above in an issue so the app can learn this TrueNAS version's format.")
    return _check("App identification", "ok", "No apps with their own container network are running.")


def _zfs_check():
    z = dict(collector.state.zfs)
    if z["available"] is None:
        return _check("ZFS dataset counters", "warn", "Not read yet.")
    if not z["available"]:
        return _check("ZFS dataset counters", "warn", z["error"] or "Unavailable.",
                      "Per-dataset data needs /proc/spl/kstat/zfs, which TrueNAS SCALE containers normally see.")
    return _check("ZFS dataset counters", "ok",
                  f"{z['datasets']} datasets across pool(s) {', '.join(z['pools'])}.", data=z)


def _lookup_checks():
    st = lookups.snapshot()
    hint = None if config.LOOKUPS else "LOOKUPS=false: put files in the data volume's reference folder yourself, or turn it on."
    checks = []
    for key, name in (("mac_vendors", "Device maker list (IEEE)"), ("country", "Country database (DB-IP Lite)"),
                      ("asn", "Company database (DB-IP Lite)")):
        s = st[key]
        if s["loaded"]:
            when = time.strftime("%Y-%m-%d", time.gmtime(s["updated"])) if s["updated"] else "unknown date"
            extra = f", {s['entries']} prefixes" if key == "mac_vendors" else ""
            checks.append(_check(name, "warn" if s["error"] else "ok",
                                 f"Loaded (from {when}{extra})." + (f" Last refresh failed: {s['error']}" if s["error"] else "")))
        else:
            checks.append(_check(name, "off" if not config.LOOKUPS else "warn",
                                 s["error"] or ("Downloading…" if config.LOOKUPS else "Not loaded."),
                                 hint or "The NAS needs internet access to download it. It retries every 6 hours."))
    if config.REVERSE_DNS:
        checks.append(_check("Reverse DNS", "ok", "On: device names are looked up through the NAS's DNS servers once a day per address."))
    else:
        checks.append(_check("Reverse DNS", "off", "REVERSE_DNS=false: no reverse DNS lookups are made. Name devices in the dashboard instead."))
    return checks


def _exposure_check():
    try:
        data = exposure.report(24)
    except Exception as exc:
        return _check("Clients from the internet", "warn", f"Couldn't check: {exc}")
    n = data["internet_clients"]
    if not n:
        return _check("Clients from the internet", "ok", "No clients connected from the internet in the last 24 hours.")
    reached = ", ".join(s["service"] for s in data["services"][:5])
    return _check("Clients from the internet", "warn",
                  f"{n} client{'s' if n != 1 else ''} connected from the internet in the last 24 hours, reaching: {reached}.",
                  "Expected if you forward ports to the NAS (for example for Plex). If not, check your router's "
                  "port forwarding and UPnP settings.",
                  {"services": data["services"]})


def _db_check():
    try:
        stats = db.stats()
    except Exception as exc:
        return _check("Database", "fail", str(exc), f"Check the data volume is writable ({config.DB_PATH}).")
    size = stats["size_bytes"] or 0
    return _check("Database", "ok", f"{size / 1e6:.1f} MB, {stats['tables']['traffic']['n']} traffic rows, "
                                    f"keeping {config.RETENTION_DAYS} days.", data=stats)


def report():
    snap = collector.state.snapshot()
    if config.DEMO:
        checks = [_check("Demo mode", "warn", "DEMO=true: all data is simulated and no checks run against the NAS.")]
    else:
        checks = (_collector_checks(snap) + _api_checks(snap) + [_app_check(snap), _zfs_check()] + _lookup_checks()
                  + [_exposure_check(), _db_check()])
    return {
        "generated_at": int(time.time()),
        "version": config.APP_VERSION,
        "hostname": snap["hostname"],
        "settings": {
            "TRUENAS_URL": config.TRUENAS_URL,
            "TRUENAS_API_KEY": "set" if config.TRUENAS_API_KEY else "not set",
            "TRUENAS_VERIFY_TLS": config.TRUENAS_VERIFY_TLS,
            "COLLECTOR": config.COLLECTOR,
            "POLL_INTERVAL": config.POLL_INTERVAL,
            "CONTEXT_INTERVAL": config.CONTEXT_INTERVAL,
            "RETENTION_DAYS": config.RETENTION_DAYS,
            "DASHBOARD_PASSWORD": "set" if config.DASHBOARD_PASSWORD else "not set",
            "LOOKUPS": config.LOOKUPS,
            "REVERSE_DNS": config.REVERSE_DNS,
            "AUDIT_LOG": config.AUDIT_LOG,
            "DEMO": config.DEMO,
            "kernel": os.uname().release if hasattr(os, "uname") else None,
        },
        "checks": checks,
        "recent_log": list(recent_log.records)[::-1],
    }


def redact(data):
    """Masks addresses, user names and the NAS name so a report can be shared in a public issue."""
    text = json.dumps(data, ensure_ascii=False)
    mapping = {}

    def masker(prefix):
        def sub(match):
            value = match.group(0)
            if prefix != "mac":
                try:
                    ipaddress.ip_address(value)
                except ValueError:
                    return value
            if value not in mapping:
                mapping[value] = f"<{prefix}-{sum(1 for v in mapping.values() if v.startswith('<' + prefix)) + 1}>"
            return mapping[value]
        return sub

    text = MAC.sub(masker("mac"), text)
    text = IPV4.sub(masker("ip"), text)
    text = IPV6.sub(masker("ip6"), text)
    words = [w for w in db.known_users() + [data.get("hostname") or ""] if len(w) >= 3]
    for word in sorted(set(words), key=len, reverse=True):
        text = re.sub(rf"\b{re.escape(json.dumps(word)[1:-1])}\b", "<name>", text)
    return json.loads(text)
