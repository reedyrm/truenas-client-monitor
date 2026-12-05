"""Per-dataset read and write bytes from ZFS kstats, attributed to clients with open file-share sessions.

OpenZFS keeps counters for every dataset in /proc/spl/kstat/zfs/<pool>/objset-0x<id>. They count bytes
read and written through the filesystem (cache hits included), whoever asked: SMB, NFS, apps or local jobs.
Scrubs and resilvers do not go through this layer, so they don't show up.
"""

import glob
import os
from collections import defaultdict

FILE_SERVICE_PORTS = {("tcp", 445), ("tcp", 139), ("tcp", 2049), ("udp", 2049)}
UNATTRIBUTED = ""


def parse_objset(text):
    """Returns (dataset_name, nread, nwritten) or None."""
    values = {}
    for line in text.splitlines():
        parts = line.split(None, 2)
        if len(parts) == 3 and parts[0] in ("dataset_name", "nread", "nwritten"):
            values[parts[0]] = parts[2].strip()
    name = values.get("dataset_name")
    if not name:
        return None
    try:
        return name, int(values.get("nread", 0)), int(values.get("nwritten", 0))
    except ValueError:
        return None


def read_kstats(root):
    """{dataset: (nread, nwritten)} for every dataset of every imported pool."""
    result = {}
    for path in glob.glob(os.path.join(root, "*", "objset-*")):
        try:
            with open(path) as f:
                parsed = parse_objset(f.read())
        except OSError:
            continue
        if parsed:
            name, nread, nwritten = parsed
            result[name] = (nread, nwritten)
    return result


class CounterDeltas:
    """Turns cumulative per-dataset counters into per-interval deltas. The first reading is a baseline."""

    def __init__(self):
        self.prev = None

    def update(self, current):
        prev, self.prev = self.prev, dict(current)
        if prev is None:
            return {}
        deltas = {}
        for name, (r, w) in current.items():
            if name not in prev:
                continue  # newly created or imported: baseline it
            pr, pw = prev[name]
            dr = r - pr if r >= pr else r  # counter reset (pool re-imported): count from zero
            dw = w - pw if w >= pw else w
            if dr or dw:
                deltas[name] = (dr, dw)
        return deltas


def path_to_dataset(path, datasets):
    """Maps a share path such as /mnt/tank/media/movies to the longest matching dataset (tank/media)."""
    if not path:
        return None
    rel = path.strip().rstrip("/")
    if rel.startswith("/mnt/"):
        rel = rel[len("/mnt/"):]
    best = None
    for name in datasets:
        if (rel == name or rel.startswith(name + "/")) and (best is None or len(name) > len(best)):
            best = name
    return best


def datasets_under(path, datasets):
    """The dataset holding path plus every child dataset below it (a share exposes its children too)."""
    top = path_to_dataset(path, datasets)
    if not top:
        return set()
    return {name for name in datasets if name == top or name.startswith(top + "/")}


def session_map(sessions, nfs_exports, datasets):
    """sessions: iterable of (peer_ip, kind, path or None). Returns {dataset: set(peer_ip)}.

    NFSv4 sessions don't say which export they use, so those peers are candidates for every NFS export.
    """
    result = defaultdict(set)
    for ip, kind, path in sessions:
        if path:
            targets = datasets_under(path, datasets)
        elif kind == "nfs":
            targets = set().union(*(datasets_under(p, datasets) for p in nfs_exports)) if nfs_exports else set()
        else:
            targets = set()
        for name in targets:
            result[name].add(ip)
    return result


def file_service_bytes(deltas):
    """deltas from flows.DeltaTracker -> {peer_ip: [bytes_to_peer, bytes_from_peer]} for SMB and NFS only."""
    result = defaultdict(lambda: [0, 0])
    for flow, d_to, d_from in deltas:
        if flow.direction == "inbound" and (flow.proto, flow.port) in FILE_SERVICE_PORTS:
            result[flow.peer_ip][0] += d_to
            result[flow.peer_ip][1] += d_from
    return result


def _split(total, weights):
    """Splits total across weights (dict) proportionally; integer parts that sum to total."""
    weight_sum = sum(weights.values())
    if total <= 0 or weight_sum <= 0:
        return {}
    parts, given = {}, 0
    items = sorted(weights.items(), key=lambda kv: kv[1], reverse=True)
    for i, (key, weight) in enumerate(items):
        share = total - given if i == len(items) - 1 else int(total * weight / weight_sum)
        parts[key] = share
        given += share
    return parts


def attribute(ds_deltas, sessions_by_dataset, peer_bytes):
    """Estimates which client caused each dataset's reads and writes in one polling interval.

    Reads are split across clients with a session on the dataset, in proportion to the data each pulled
    over SMB/NFS in the same interval; writes in proportion to the data each sent. Whatever no client
    accounts for (apps, local jobs, replication) is kept under UNATTRIBUTED.

    Returns [(dataset, peer_ip, nread, nwritten)].
    """
    rows = defaultdict(lambda: [0, 0])
    for name, (dr, dw) in ds_deltas.items():
        candidates = sessions_by_dataset.get(name, set())
        for idx, total in ((0, dr), (1, dw)):
            weights = {ip: peer_bytes[ip][idx] for ip in candidates if ip in peer_bytes and peer_bytes[ip][idx] > 0}
            # A client can't cause more file I/O than it moved over the network, give or take caching:
            # cap its share at the bytes it transferred so local activity isn't blamed on it.
            moved = sum(weights.values())
            attributable = min(total, moved) if moved else 0
            for ip, share in _split(attributable, weights).items():
                rows[(name, ip)][idx] += share
            if total - attributable > 0:
                rows[(name, UNATTRIBUTED)][idx] += total - attributable
    return [(name, ip, r, w) for (name, ip), (r, w) in rows.items() if r or w]
