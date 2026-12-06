"""Synthetic data for trying the dashboard without a TrueNAS host (DEMO=true). Never used otherwise."""

import math
import random
import time

from . import db, services

CLIENTS = [
    ("192.168.1.20", "00:1a:2b:00:00:20", "media-player.lan", [("tcp", 32400, 9e6), ("tcp", 445, 4e5)]),
    ("192.168.1.31", "00:1a:2c:00:00:31", "workstation.lan", [("tcp", 445, 3e6), ("tcp", 22, 2e4)]),
    ("192.168.1.42", "00:1a:2d:00:00:42", "backup-server.lan", [("tcp", 2049, 5e6)]),
    ("192.168.1.55", "00:1a:2c:00:00:55", "laptop.lan", [("tcp", 445, 8e5), ("tcp", 443, 5e4)]),
    ("192.168.1.60", "00:1a:2d:00:00:60", "hypervisor.lan", [("tcp", 3260, 2e6)]),
    ("192.168.1.77", "06:5e:91:00:00:77", "phone.lan", [("tcp", 8096, 6e5)]),
    ("192.168.1.90", "00:1a:2e:00:00:90", None, [("tcp", 445, 1e5)]),
    # Streaming from outside the home through a forwarded Plex port (no MAC: not on the LAN).
    ("203.0.113.45", None, "cpe-203-0-113-45.example-isp.net", [("tcp", 32400, 1.5e6)]),
    ("198.51.100.23", None, None, [("tcp", 32400, 4e5)]),
]
OUTBOUND = [
    ("203.0.113.10", "update-mirror.example", [("tcp", 443, 4e5)]),
    ("198.51.100.7", "cloud-backup.example", [("tcp", 443, 1.5e6)]),
    ("192.0.2.53", "dns.example", [("udp", 53, 2e3)]),
]
CONTEXT = [
    ("192.168.1.20", "smb", "media (/mnt/tank/media)", "plex"),
    ("192.168.1.31", "smb", "projects (/mnt/tank/projects)", "alex"),
    ("192.168.1.31", "smb", "home (/mnt/tank/home)", "alex"),
    ("192.168.1.42", "nfs", "NFSv4", "backup-server"),
    ("192.168.1.55", "smb", "photos (/mnt/tank/photos)", "sam"),
    ("192.168.1.60", "iscsi", "vm-storage", "iqn.2024-01.lan.hypervisor"),
    ("192.168.1.90", "smb", "(connected, no share open)", "guest"),
]
APP_PORTS = {("tcp", 32400): "plex", ("tcp", 8096): "jellyfin"}
# Connections apps make themselves, identified by their container network.
APP_OUTBOUND = [
    ("203.0.113.80", "peer-swarm.example", "qbittorrent", [("tcp", 51413, 1.2e6)]),
    ("192.0.2.140", "metadata.example", "plex", [("tcp", 443, 6e4)]),
    ("198.51.100.90", "sync-relay.example", "nextcloud", [("tcp", 443, 2e5)]),
]
# Clearly fictional names; documentation-range IPs and private-use ASNs only.
VENDORS = {"001A2B": "Example Media Devices", "001A2C": "Example Computers", "001A2D": "Example Servers",
           "001A2E": "Example Electronics"}
GEO = {
    "203.0.113.10": {"country": "US", "country_name": "United States", "org": "Example Mirror Network", "asn": 64500},
    "198.51.100.7": {"country": "NL", "country_name": "Netherlands", "org": "Example Cloud Storage", "asn": 64501},
    "192.0.2.53": {"country": "DE", "country_name": "Germany", "org": "Example DNS", "asn": 64502},
    "203.0.113.45": {"country": "US", "country_name": "United States", "org": "Example Home Broadband", "asn": 64503},
    "198.51.100.23": {"country": "CA", "country_name": "Canada", "org": "Example Mobile Networks", "asn": 64504},
    "203.0.113.80": {"country": "SE", "country_name": "Sweden", "org": "Example Residential ISP", "asn": 64505},
    "192.0.2.140": {"country": "US", "country_name": "United States", "org": "Example Media Metadata", "asn": 64506},
    "198.51.100.90": {"country": "FR", "country_name": "France", "org": "Example Hosting", "asn": 64507},
}
DATASET_OF = {"media": "tank/media", "projects": "tank/projects", "home": "tank/home", "photos": "tank/photos"}
NFS_DATASET = "tank/backups"


def install_lookups(lookups):
    with lookups.lock:
        lookups.vendors = dict(VENDORS)
    lookups.overrides = dict(GEO)


def _dataset_rows(traffic_rows, rng):
    """Dataset I/O consistent with the simulated SMB/NFS traffic, plus some app and local activity."""
    shares = {}
    for ip, kind, detail, _ in CONTEXT:
        name = detail.split(" ", 1)[0]
        if kind == "smb" and name in DATASET_OF:
            shares.setdefault(ip, []).append(DATASET_OF[name])
        elif kind == "nfs":
            shares.setdefault(ip, []).append(NFS_DATASET)
    out = {}
    for ts, ip, direction, _proto, port, _label, to_peer, from_peer, *_ in traffic_rows:
        if direction != "inbound":
            continue
        if port in (445, 2049) and shares.get(ip):
            targets = shares[ip]
            weights = [1.0] if len(targets) == 1 else [0.7] + [0.3 / (len(targets) - 1)] * (len(targets) - 1)
            for ds, weight in zip(targets, weights):
                key = (ts, ds, ip)
                r, w = out.get(key, (0, 0))
                out[key] = (r + int(to_peer * 0.92 * weight), w + int(from_peer * 0.85 * weight))
        elif port in (32400, 8096):  # streaming apps read media locally: not tied to a share session
            key = (ts, "tank/media", "")
            r, w = out.get(key, (0, 0))
            out[key] = (r + int(to_peer * 0.95), w)
    if traffic_rows:
        ts = traffic_rows[0][0]
        out[(ts, "tank/ix-apps", "")] = (int(rng.uniform(2e5, 2e6)), int(rng.uniform(5e5, 4e6)))
    return [(ts, ds, ip, r, w) for (ts, ds, ip), (r, w) in out.items() if r or w]


def _rows_for_minute(ts, rng):
    hour = (ts % 86400) / 3600
    daily = 0.35 + 0.65 * max(0.0, math.sin((hour - 7) / 24 * 2 * math.pi))
    rows = []
    for ip, _, _, ports in CLIENTS:
        for proto, port, rate in ports:
            if rng.random() < 0.25:
                continue
            down = rate * 60 * daily * rng.uniform(0.3, 1.6)
            up = down * rng.uniform(0.02, 0.15)
            label = services.label("inbound", proto, port, APP_PORTS)
            rows.append((ts, ip, "inbound", proto, port, label, int(down), int(up)))
    for ip, _, ports in OUTBOUND:
        for proto, port, rate in ports:
            if rng.random() < 0.5:
                continue
            up = rate * 60 * rng.uniform(0.2, 1.4)
            label = services.label("outbound", proto, port, APP_PORTS)
            rows.append((ts, ip, "outbound", proto, port, label, int(up), int(up * rng.uniform(0.05, 0.4))))
    for ip, _, app, ports in APP_OUTBOUND:
        for proto, port, rate in ports:
            if rng.random() < 0.4:
                continue
            up = rate * 60 * rng.uniform(0.2, 1.4)
            label = services.label("outbound", proto, port, APP_PORTS, app)
            rows.append((ts, ip, "outbound", proto, port, label, int(up), int(up * rng.uniform(0.1, 0.8)), app))
    return rows


def seed(days=7):
    rng = random.Random(7)  # nosec B311  # simulated demo data, not security-related
    now = int(time.time()) // 60 * 60
    with db.connect() as conn:
        if conn.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]:
            return
    batch, io_batch = [], []
    for ts in range(now - days * 86400, now + 1, 60):
        rows = _rows_for_minute(ts, rng)
        batch.extend(rows)
        io_batch.extend(_dataset_rows(rows, rng))
        if len(batch) > 20000:
            db.add_traffic(batch)
            db.add_dataset_io(io_batch)
            batch, io_batch = [], []
    db.add_traffic(batch)
    db.add_dataset_io(io_batch)
    seen = ({ip: mac for ip, mac, _, _ in CLIENTS} | {ip: None for ip, _, _ in OUTBOUND}
            | {ip: None for ip, *_ in APP_OUTBOUND})
    db.touch_peers(seen, now)
    for ip, _, host, _ in CLIENTS:
        db.set_hostname(ip, host)
    for ip, host, *_ in OUTBOUND + APP_OUTBOUND:
        db.set_hostname(ip, host)
    db.add_context(CONTEXT, now)


def live_loop():
    rng = random.Random()  # nosec B311  # simulated demo data, not security-related
    while True:
        time.sleep(60)
        now = int(time.time()) // 60 * 60
        rows = _rows_for_minute(now, rng)
        db.add_traffic(rows)
        db.add_dataset_io(_dataset_rows(rows, rng))
        db.touch_peers({ip: mac for ip, mac, _, _ in CLIENTS}, now)
        db.add_context(CONTEXT, now)
