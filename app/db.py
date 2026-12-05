import os
import sqlite3
import time
from collections import defaultdict
from contextlib import contextmanager

from . import config

SCHEMA = """
CREATE TABLE IF NOT EXISTS traffic (
    ts INTEGER NOT NULL,
    peer_ip TEXT NOT NULL,
    direction TEXT NOT NULL,
    proto TEXT NOT NULL,
    port INTEGER NOT NULL,
    service TEXT NOT NULL,
    to_peer INTEGER NOT NULL DEFAULT 0,
    from_peer INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts, peer_ip, direction, proto, port)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS traffic_dir_ts ON traffic(direction, ts);
CREATE INDEX IF NOT EXISTS traffic_peer_ts ON traffic(peer_ip, ts);
CREATE TABLE IF NOT EXISTS peers (
    ip TEXT PRIMARY KEY,
    mac TEXT,
    hostname TEXT,
    alias TEXT,
    first_seen INTEGER,
    last_seen INTEGER,
    resolved_at INTEGER
);
CREATE TABLE IF NOT EXISTS context (
    peer_ip TEXT NOT NULL,
    kind TEXT NOT NULL,
    detail TEXT NOT NULL,
    user TEXT NOT NULL DEFAULT '',
    first_seen INTEGER NOT NULL,
    last_seen INTEGER NOT NULL,
    PRIMARY KEY (peer_ip, kind, detail, user)
) WITHOUT ROWID;
"""

BUCKETS = ((2, 60), (36, 900), (24 * 8, 7200), (10**9, 21600))


@contextmanager
def connect():
    conn = sqlite3.connect(config.DB_PATH, timeout=15)
    conn.row_factory = sqlite3.Row
    try:
        with conn:
            yield conn
    finally:
        conn.close()


def init():
    os.makedirs(os.path.dirname(config.DB_PATH) or ".", exist_ok=True)
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        conn.executescript(SCHEMA)


def add_traffic(rows):
    """rows: iterable of (minute_ts, peer_ip, direction, proto, port, service, to_peer, from_peer)."""
    with connect() as conn:
        conn.executemany(
            """INSERT INTO traffic (ts, peer_ip, direction, proto, port, service, to_peer, from_peer)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (ts, peer_ip, direction, proto, port) DO UPDATE SET
                   to_peer = to_peer + excluded.to_peer,
                   from_peer = from_peer + excluded.from_peer,
                   service = excluded.service""",
            rows,
        )


def touch_peers(seen, now):
    """seen: dict of ip -> mac (or None)."""
    with connect() as conn:
        conn.executemany(
            """INSERT INTO peers (ip, mac, first_seen, last_seen) VALUES (?, ?, ?, ?)
               ON CONFLICT (ip) DO UPDATE SET last_seen = excluded.last_seen,
                   mac = COALESCE(excluded.mac, peers.mac)""",
            [(ip, mac, now, now) for ip, mac in seen.items()],
        )


def peers_needing_resolution(max_age, limit=50):
    cutoff = int(time.time()) - max_age
    with connect() as conn:
        rows = conn.execute(
            "SELECT ip FROM peers WHERE resolved_at IS NULL OR resolved_at < ? ORDER BY last_seen DESC LIMIT ?",
            (cutoff, limit),
        ).fetchall()
    return [r["ip"] for r in rows]


def set_hostname(ip, hostname):
    with connect() as conn:
        conn.execute(
            "UPDATE peers SET hostname = ?, resolved_at = ? WHERE ip = ?",
            (hostname, int(time.time()), ip),
        )


def set_alias(ip, alias):
    now = int(time.time())
    with connect() as conn:
        conn.execute(
            """INSERT INTO peers (ip, alias, first_seen, last_seen) VALUES (?, ?, ?, ?)
               ON CONFLICT (ip) DO UPDATE SET alias = excluded.alias""",
            (ip, alias or None, now, now),
        )


def add_context(entries, now):
    """entries: iterable of (peer_ip, kind, detail, user)."""
    with connect() as conn:
        conn.executemany(
            """INSERT INTO context (peer_ip, kind, detail, user, first_seen, last_seen) VALUES (?, ?, ?, ?, ?, ?)
               ON CONFLICT (peer_ip, kind, detail, user) DO UPDATE SET last_seen = excluded.last_seen""",
            [(ip, kind, detail, user or "", now, now) for ip, kind, detail, user in entries],
        )


def prune(retention_days):
    cutoff = int(time.time()) - retention_days * 86400
    with connect() as conn:
        conn.execute("DELETE FROM traffic WHERE ts < ?", (cutoff,))
        conn.execute("DELETE FROM context WHERE last_seen < ?", (cutoff,))
        conn.execute("DELETE FROM peers WHERE last_seen < ? AND alias IS NULL", (cutoff,))


def bucket_seconds(hours):
    return next(size for limit, size in BUCKETS if hours <= limit)


def _since(hours):
    return int(time.time()) - int(hours * 3600)


def summary(hours, direction):
    with connect() as conn:
        row = conn.execute(
            """SELECT COALESCE(SUM(to_peer), 0) AS to_peer, COALESCE(SUM(from_peer), 0) AS from_peer,
                      COUNT(DISTINCT peer_ip) AS peers
               FROM traffic WHERE direction = ? AND ts >= ?""",
            (direction, _since(hours)),
        ).fetchone()
        top = conn.execute(
            """SELECT service, SUM(to_peer + from_peer) AS total FROM traffic
               WHERE direction = ? AND ts >= ? GROUP BY service ORDER BY total DESC LIMIT 1""",
            (direction, _since(hours)),
        ).fetchone()
    result = dict(row)
    result["top_service"] = dict(top) if top else None
    return result


def peers(hours, direction):
    since = _since(hours)
    with connect() as conn:
        rows = conn.execute(
            """SELECT t.peer_ip AS ip, SUM(t.to_peer) AS to_peer, SUM(t.from_peer) AS from_peer,
                      p.mac, p.hostname, p.alias, p.last_seen
               FROM traffic t LEFT JOIN peers p ON p.ip = t.peer_ip
               WHERE t.direction = ? AND t.ts >= ?
               GROUP BY t.peer_ip
               ORDER BY SUM(t.to_peer + t.from_peer) DESC
               LIMIT 500""",
            (direction, since),
        ).fetchall()
        services = conn.execute(
            """SELECT peer_ip, service, SUM(to_peer) AS to_peer, SUM(from_peer) AS from_peer
               FROM traffic WHERE direction = ? AND ts >= ?
               GROUP BY peer_ip, service ORDER BY SUM(to_peer + from_peer) DESC""",
            (direction, since),
        ).fetchall()
        contexts = conn.execute(
            "SELECT peer_ip, kind, detail, user, last_seen FROM context WHERE last_seen >= ? ORDER BY last_seen DESC",
            (since,),
        ).fetchall()
    by_peer_services, by_peer_context = defaultdict(list), defaultdict(list)
    for s in services:
        by_peer_services[s["peer_ip"]].append(
            {"service": s["service"], "to_peer": s["to_peer"], "from_peer": s["from_peer"]}
        )
    for c in contexts:
        by_peer_context[c["peer_ip"]].append(
            {"kind": c["kind"], "detail": c["detail"], "user": c["user"], "last_seen": c["last_seen"]}
        )
    result = []
    for r in rows:
        item = dict(r)
        item["services"] = by_peer_services[r["ip"]]
        item["context"] = by_peer_context[r["ip"]]
        result.append(item)
    return result


def services(hours, direction, peer=None):
    sql = """SELECT service, SUM(to_peer) AS to_peer, SUM(from_peer) AS from_peer
             FROM traffic WHERE direction = ? AND ts >= ?"""
    args = [direction, _since(hours)]
    if peer:
        sql += " AND peer_ip = ?"
        args.append(peer)
    sql += " GROUP BY service ORDER BY SUM(to_peer + from_peer) DESC"
    with connect() as conn:
        return [dict(r) for r in conn.execute(sql, args).fetchall()]


def timeseries(hours, direction, peer=None, top=5):
    size = bucket_seconds(hours)
    end = int(time.time()) // size * size
    start = end - (int(hours * 3600) // size - 1) * size
    buckets = list(range(start, end + 1, size))
    index = {b: i for i, b in enumerate(buckets)}

    with connect() as conn:
        if peer:
            rows = conn.execute(
                """SELECT (ts / ?) * ? AS b, SUM(to_peer) AS to_peer, SUM(from_peer) AS from_peer
                   FROM traffic WHERE direction = ? AND peer_ip = ? AND ts >= ? GROUP BY b""",
                (size, size, direction, peer, start),
            ).fetchall()
            series = {"to_peer": [0.0] * len(buckets), "from_peer": [0.0] * len(buckets)}
            for r in rows:
                i = index.get(r["b"])
                if i is not None:
                    series["to_peer"][i] = r["to_peer"] / size
                    series["from_peer"][i] = r["from_peer"] / size
            return {
                "bucket_seconds": size,
                "buckets": buckets,
                "series": [{"key": k, "values": v} for k, v in series.items()],
            }

        top_rows = conn.execute(
            """SELECT t.peer_ip, p.alias, p.hostname FROM traffic t LEFT JOIN peers p ON p.ip = t.peer_ip
               WHERE t.direction = ? AND t.ts >= ?
               GROUP BY t.peer_ip ORDER BY SUM(t.to_peer + t.from_peer) DESC LIMIT ?""",
            (direction, start, top),
        ).fetchall()
        top_ips = [r["peer_ip"] for r in top_rows]
        rows = conn.execute(
            """SELECT (ts / ?) * ? AS b, peer_ip, SUM(to_peer + from_peer) AS total
               FROM traffic WHERE direction = ? AND ts >= ? GROUP BY b, peer_ip""",
            (size, size, direction, start),
        ).fetchall()

    values = {ip: [0.0] * len(buckets) for ip in top_ips}
    other = [0.0] * len(buckets)
    for r in rows:
        i = index.get(r["b"])
        if i is None:
            continue
        target = values.get(r["peer_ip"], other)
        target[i] += r["total"] / size
    series = [
        {"key": r["peer_ip"], "label": r["alias"] or r["hostname"] or r["peer_ip"], "values": values[r["peer_ip"]]}
        for r in top_rows
    ]
    if any(other):
        series.append({"key": "__other__", "label": "Everyone else", "values": other})
    return {"bucket_seconds": size, "buckets": buckets, "series": series}
