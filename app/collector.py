import json
import logging
import os
import socket
import subprocess  # nosec B404  # only fixed argument lists are run, never a shell
import threading
import time
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor

from . import config, db, flows, services, truenas, zfs
from .lookups import lookups

log = logging.getLogger("collector")

ACCT_PATH = "/proc/sys/net/netfilter/nf_conntrack_acct"
PROC_CONNTRACK = "/proc/net/nf_conntrack"
SMB_PORTS = {("tcp", 445), ("tcp", 139)}


class State:
    def __init__(self):
        self.lock = threading.Lock()
        self.mode = None
        self.conntrack_acct = None
        self.last_poll = None
        self.last_error = None
        self.api_status = "not configured" if not config.TRUENAS_API_KEY else "connecting"
        self.api_error = None
        self.api_last_ok = None
        self.hostname = socket.gethostname()
        self.app_ports = {}
        self.app_resolver = truenas.AppResolver()
        self.app_bytes = 0  # bytes in the last poll attributed to an app by container address
        self.sessions = []
        self.nfs_exports = []
        self.client = None
        self.nets = None
        self.flows_seen = 0
        self.smb_peers = set()  # addresses with an SMB connection to the NAS in the last poll
        self.neighbors = 0
        self.zfs = {"available": None, "datasets": 0, "pools": [], "error": None}

    def snapshot(self):
        with self.lock:
            return {
                "collector": self.mode,
                "conntrack_acct": self.conntrack_acct,
                "last_poll": self.last_poll,
                "collector_error": self.last_error,
                "api_status": self.api_status,
                "api_error": self.api_error,
                "api_last_ok": self.api_last_ok,
                "hostname": self.hostname,
                "apps_mapped": len(self.app_ports),
                "app_networks": len(self.app_resolver),
                "zfs_available": self.zfs["available"],
                "demo": config.DEMO,
                "reverse_dns": config.REVERSE_DNS,
            }


state = State()


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=20, check=True).stdout  # nosec B603  # cmd is a constant list


def read_host_networks():
    try:
        return flows.parse_ip_addr_json(json.loads(_run(["ip", "-j", "addr", "show"])))
    except Exception as exc:
        log.warning("could not read host addresses: %s", exc)
        return flows.HostNetworks(frozenset(), ())


def read_neighbors():
    try:
        data = json.loads(_run(["ip", "-j", "neigh", "show"]))
    except Exception:
        return {}
    return {n["dst"]: n["lladdr"] for n in data if n.get("dst") and n.get("lladdr")}


def conntrack_acct_enabled():
    try:
        with open(ACCT_PATH) as f:
            return f.read().strip() == "1"
    except OSError:
        return None


def read_conntrack_text():
    try:
        return _run(["conntrack", "-L"])
    except Exception as exc:
        if os.path.exists(PROC_CONNTRACK):
            with open(PROC_CONNTRACK) as f:
                return f.read()
        raise RuntimeError(f"conntrack unavailable: {exc}") from exc


def collect_flows(nets):
    acct = conntrack_acct_enabled()
    with state.lock:
        state.conntrack_acct = acct
    use_conntrack = config.COLLECTOR == "conntrack" or (config.COLLECTOR == "auto" and acct)
    if use_conntrack:
        mode = "conntrack"
        result = flows.parse_conntrack(read_conntrack_text(), nets)
    else:
        mode = "ss"
        listening = flows.parse_ss_listening(_run(["ss", "-tlnH"]))
        result = flows.parse_ss(_run(["ss", "-tinH", "state", "established"]), listening, nets)
    with state.lock:
        if state.mode and state.mode != mode:
            log.info("collector switched from %s to %s", state.mode, mode)
        state.mode = mode
    return mode, result


def aggregate(deltas, app_ports, now, resolver=None):
    """Per-minute rows: (minute, peer, direction, proto, port, service, to_peer, from_peer, app)."""
    minute = now // 60 * 60
    totals = defaultdict(lambda: [0, 0])
    for flow, d_to, d_from in deltas:
        app = (resolver.app_for(flow.local_ip) if resolver else None) or ""
        key = (flow.peer_ip, flow.direction, flow.proto, flow.port, app)
        totals[key][0] += d_to
        totals[key][1] += d_from
    return [
        (minute, ip, direction, proto, port, services.label(direction, proto, port, app_ports, app), t, f, app)
        for (ip, direction, proto, port, app), (t, f) in totals.items()
    ]


def read_zfs():
    """Current per-dataset counters, or {} when the kstats aren't visible."""
    root = config.ZFS_KSTAT_DIR
    if not os.path.isdir(root):
        with state.lock:
            state.zfs = {"available": False, "datasets": 0, "pools": [],
                         "error": f"{root} not found (not a ZFS host, or hidden from the container)"}
        return {}
    counters = zfs.read_kstats(root)
    with state.lock:
        state.zfs = {"available": bool(counters), "datasets": len(counters),
                     "pools": sorted({name.split("/", 1)[0] for name in counters}),
                     "error": None if counters else f"no objset-* files under {root}"}
    return counters


def dataset_rows(zfs_tracker, deltas, now):
    counters = read_zfs()
    ds_deltas = zfs_tracker.update(counters)
    if not ds_deltas:
        return []
    with state.lock:
        sessions, exports = list(state.sessions), list(state.nfs_exports)
    by_dataset = zfs.session_map(sessions, exports, counters.keys())
    minute = now // 60 * 60
    return [(minute, *row) for row in zfs.attribute(ds_deltas, by_dataset, zfs.file_service_bytes(deltas))]


def smb_peers(current):
    """Addresses with an SMB connection to the NAS among the flows of one poll."""
    return {f.peer_ip for f in current if f.direction == "inbound" and (f.proto, f.port) in SMB_PORTS}


def traffic_loop():
    trackers = {}
    zfs_tracker = zfs.CounterDeltas()
    nets, nets_at = None, 0
    while True:
        started = time.time()
        try:
            if not nets or started - nets_at > 300:
                nets, nets_at = read_host_networks(), started
                with state.lock:
                    state.nets = nets
            mode, current = collect_flows(nets)
            tracker = trackers.setdefault(mode, flows.DeltaTracker())
            deltas = tracker.update(current)
            now = int(time.time())
            with state.lock:
                app_ports = dict(state.app_ports)
                resolver = state.app_resolver
            rows = aggregate(deltas, app_ports, now, resolver)
            if rows:
                db.add_traffic(rows)
            try:
                io_rows = dataset_rows(zfs_tracker, deltas, now)
                if io_rows:
                    db.add_dataset_io(io_rows)
            except Exception as exc:
                log.warning("ZFS dataset counters failed: %s", exc)
                with state.lock:
                    state.zfs["error"] = str(exc)
            neighbors = read_neighbors()
            db.touch_peers({ip: neighbors.get(ip) for ip in {r[1] for r in rows}}, now)
            with state.lock:
                state.last_poll = now
                state.last_error = None
                state.flows_seen = len(current)
                state.smb_peers = smb_peers(current)
                state.app_bytes = sum(r[6] + r[7] for r in rows if r[8])
                state.neighbors = len(neighbors)
        except Exception as exc:
            log.exception("poll failed")
            with state.lock:
                state.last_error = str(exc)
        time.sleep(max(1.0, config.POLL_INTERVAL - (time.time() - started)))


def context_loop():
    if not config.TRUENAS_API_KEY:
        log.warning("TRUENAS_API_KEY not set: share, user and app labels are disabled")
        return
    client = truenas.Client(config.TRUENAS_URL, config.TRUENAS_API_KEY, config.TRUENAS_VERIFY_TLS)
    with state.lock:
        state.client = client
    while True:
        try:
            with state.lock:
                peers = set(state.smb_peers)
            ctx = truenas.fetch_context(client, peers)
            now = int(time.time())
            if ctx.entries:
                db.add_context(ctx.entries, now)
            with state.lock:
                state.app_ports = ctx.app_ports
                state.app_resolver = ctx.app_resolver
                state.sessions = ctx.sessions
                state.nfs_exports = ctx.nfs_exports
                if ctx.hostname:
                    state.hostname = ctx.hostname
                state.api_status = "connected"
                state.api_error = None
                state.api_last_ok = now
        except Exception as exc:
            log.warning("TrueNAS API error: %s", exc)
            client.close()
            with state.lock:
                state.api_status = "error"
                state.api_error = str(exc)
        time.sleep(config.CONTEXT_INTERVAL)


def _reverse_dns(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except OSError:
        return None


def resolver_loop():
    with ThreadPoolExecutor(max_workers=4) as pool:
        while True:
            try:
                ips = db.peers_needing_resolution(max_age=86400)
                for ip, name in zip(ips, pool.map(_reverse_dns, ips)):
                    db.set_hostname(ip, name)
            except Exception:
                log.exception("reverse DNS pass failed")
            time.sleep(60)


def prune_loop():
    while True:
        try:
            db.prune(config.RETENTION_DAYS)
        except Exception:
            log.exception("prune failed")
        time.sleep(3600)


def start():
    loops = [prune_loop]
    if config.DEMO:
        from . import demo

        demo.seed()
        demo.install_lookups(lookups)
        state.hostname = "truenas-demo"
        loops.append(demo.live_loop)
    else:
        loops += [traffic_loop, context_loop]
        if config.REVERSE_DNS:
            loops.append(resolver_loop)
        if config.LOOKUPS:
            loops.append(lookups.update_loop)
        else:
            lookups.load()
    for loop in loops:
        threading.Thread(target=loop, name=loop.__name__, daemon=True).start()
