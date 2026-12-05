"""Synthetic data for trying the dashboard without a TrueNAS host (DEMO=true). Never used otherwise."""

import math
import random
import time

from . import db, services

CLIENTS = [
    ("192.168.1.20", "aa:bb:cc:00:00:20", "media-player.lan", [("tcp", 32400, 9e6), ("tcp", 445, 4e5)]),
    ("192.168.1.31", "aa:bb:cc:00:00:31", "workstation.lan", [("tcp", 445, 3e6), ("tcp", 22, 2e4)]),
    ("192.168.1.42", "aa:bb:cc:00:00:42", "backup-server.lan", [("tcp", 2049, 5e6)]),
    ("192.168.1.55", "aa:bb:cc:00:00:55", "laptop.lan", [("tcp", 445, 8e5), ("tcp", 443, 5e4)]),
    ("192.168.1.60", "aa:bb:cc:00:00:60", "hypervisor.lan", [("tcp", 3260, 2e6)]),
    ("192.168.1.77", "aa:bb:cc:00:00:77", "phone.lan", [("tcp", 8096, 6e5)]),
    ("192.168.1.90", "aa:bb:cc:00:00:90", None, [("tcp", 445, 1e5)]),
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
    return rows


def seed(days=7):
    rng = random.Random(7)  # nosec B311  # simulated demo data, not security-related
    now = int(time.time()) // 60 * 60
    with db.connect() as conn:
        if conn.execute("SELECT COUNT(*) FROM traffic").fetchone()[0]:
            return
    batch = []
    for ts in range(now - days * 86400, now + 1, 60):
        batch.extend(_rows_for_minute(ts, rng))
        if len(batch) > 20000:
            db.add_traffic(batch)
            batch = []
    db.add_traffic(batch)
    seen = {ip: mac for ip, mac, _, _ in CLIENTS} | {ip: None for ip, _, _ in OUTBOUND}
    db.touch_peers(seen, now)
    for ip, _, host, _ in CLIENTS:
        db.set_hostname(ip, host)
    for ip, host, _ in OUTBOUND:
        db.set_hostname(ip, host)
    db.add_context(CONTEXT, now)


def live_loop():
    rng = random.Random()  # nosec B311  # simulated demo data, not security-related
    while True:
        time.sleep(60)
        now = int(time.time()) // 60 * 60
        db.add_traffic(_rows_for_minute(now, rng))
        db.touch_peers({ip: mac for ip, mac, _, _ in CLIENTS}, now)
        db.add_context(CONTEXT, now)
