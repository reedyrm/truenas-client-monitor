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
    app TEXT NOT NULL DEFAULT '',
    PRIMARY KEY (ts, peer_ip, direction, proto, port, app)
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
CREATE TABLE IF NOT EXISTS dataset_io (
    ts INTEGER NOT NULL,
    dataset TEXT NOT NULL,
    peer_ip TEXT NOT NULL,
    nread INTEGER NOT NULL DEFAULT 0,
    nwritten INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (ts, dataset, peer_ip)
) WITHOUT ROWID;
CREATE INDEX IF NOT EXISTS dataset_io_peer_ts ON dataset_io(peer_ip, ts);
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


COPY_OLD_TRAFFIC = """INSERT INTO traffic (ts, peer_ip, direction, proto, port, service, to_peer, from_peer, app)
    SELECT ts, peer_ip, direction, proto, port, service, to_peer, from_peer, '' FROM traffic_old"""


def _migrate_traffic_app(conn):
    """Adds the app column to the traffic primary key (SQLite can't alter one) in a single transaction.
    If it's interrupted nothing changes, and it runs again at the next start."""
    conn.isolation_level = None
    try:
        conn.execute("BEGIN")
        conn.execute("ALTER TABLE traffic RENAME TO traffic_old")
        conn.execute("DROP INDEX IF EXISTS traffic_dir_ts")
        conn.execute("DROP INDEX IF EXISTS traffic_peer_ts")
        for statement in SCHEMA.split(";"):
            if statement.strip():
                conn.execute(statement)
        conn.execute(COPY_OLD_TRAFFIC)
        conn.execute("DROP TABLE traffic_old")
        conn.execute("COMMIT")
    except Exception:
        conn.execute("ROLLBACK")
        raise
    finally:
        conn.isolation_level = ""


def init():
    os.makedirs(os.path.dirname(config.DB_PATH) or ".", exist_ok=True)
    with connect() as conn:
        conn.execute("PRAGMA journal_mode=WAL")
        columns = {r["name"] for r in conn.execute("PRAGMA table_info(traffic)")}
        if columns and "app" not in columns:
            _migrate_traffic_app(conn)  # databases from before app attribution
        conn.executescript(SCHEMA)


def add_traffic(rows):
    """rows: iterable of (minute_ts, peer_ip, direction, proto, port, service, to_peer, from_peer[, app])."""
    rows = [tuple(r) if len(r) == 9 else (*r, "") for r in rows]
    with connect() as conn:
        conn.executemany(
            """INSERT INTO traffic (ts, peer_ip, direction, proto, port, service, to_peer, from_peer, app)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
               ON CONFLICT (ts, peer_ip, direction, proto, port, app) DO UPDATE SET
                   to_peer = to_peer + excluded.to_peer,
                   from_peer = from_peer + excluded.from_peer,
                   service = excluded.service""",
            rows,
        )


def add_dataset_io(rows):
    """rows: iterable of (minute_ts, dataset, peer_ip, nread, nwritten). peer_ip '' means not attributed."""
    with connect() as conn:
        conn.executemany(
            """INSERT INTO dataset_io (ts, dataset, peer_ip, nread, nwritten) VALUES (?, ?, ?, ?, ?)
               ON CONFLICT (ts, dataset, peer_ip) DO UPDATE SET
                   nread = nread + excluded.nread, nwritten = nwritten + excluded.nwritten""",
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
        conn.execute("DELETE FROM dataset_io WHERE ts < ?", (cutoff,))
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


def datasets(hours, top_clients=4):
    """Per-dataset totals with the clients estimated to have caused them."""
    since = _since(hours)
    with connect() as conn:
        rows = conn.execute(
            """SELECT dataset, SUM(nread) AS nread, SUM(nwritten) AS nwritten FROM dataset_io
               WHERE ts >= ? GROUP BY dataset HAVING SUM(nread + nwritten) > 0
               ORDER BY SUM(nread + nwritten) DESC""",
            (since,),
        ).fetchall()
        clients = conn.execute(
            """SELECT d.dataset, d.peer_ip, SUM(d.nread) AS nread, SUM(d.nwritten) AS nwritten,
                      p.alias, p.hostname
               FROM dataset_io d LEFT JOIN peers p ON p.ip = d.peer_ip
               WHERE d.ts >= ? GROUP BY d.dataset, d.peer_ip ORDER BY SUM(d.nread + d.nwritten) DESC""",
            (since,),
        ).fetchall()
    by_dataset = defaultdict(list)
    for c in clients:
        by_dataset[c["dataset"]].append({
            "ip": c["peer_ip"] or None,
            "label": (c["alias"] or c["hostname"] or c["peer_ip"]) if c["peer_ip"] else "Apps, local jobs or unknown",
            "nread": c["nread"],
            "nwritten": c["nwritten"],
        })
    result = []
    for r in rows:
        item = dict(r)
        attributed = [c for c in by_dataset[r["dataset"]] if c["ip"]]
        item["clients"] = attributed[:top_clients]
        item["unattributed"] = next(({"nread": c["nread"], "nwritten": c["nwritten"]}
                                     for c in by_dataset[r["dataset"]] if not c["ip"]), {"nread": 0, "nwritten": 0})
        result.append(item)
    return result


def inbound_peer_services(hours):
    """Inbound totals per client and service, with the client's MAC, for spotting internet clients."""
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            """SELECT t.peer_ip, t.service, t.proto, t.port, SUM(t.to_peer) AS to_peer,
                      SUM(t.from_peer) AS from_peer, MAX(t.ts) AS last_ts, p.mac, p.alias, p.hostname
               FROM traffic t LEFT JOIN peers p ON p.ip = t.peer_ip
               WHERE t.direction = 'inbound' AND t.ts >= ?
               GROUP BY t.peer_ip, t.service, t.proto, t.port""",
            (_since(hours),),
        ).fetchall()]


def peer_datasets(hours, peer):
    with connect() as conn:
        return [dict(r) for r in conn.execute(
            """SELECT dataset, SUM(nread) AS nread, SUM(nwritten) AS nwritten FROM dataset_io
               WHERE peer_ip = ? AND ts >= ? GROUP BY dataset ORDER BY SUM(nread + nwritten) DESC""",
            (peer, _since(hours)),
        ).fetchall()]


STATS_QUERIES = {
    "traffic": "SELECT COUNT(*) AS n, MIN(ts) AS oldest, MAX(ts) AS newest FROM traffic",
    "dataset_io": "SELECT COUNT(*) AS n, MIN(ts) AS oldest, MAX(ts) AS newest FROM dataset_io",
    "peers": "SELECT COUNT(*) AS n, MIN(last_seen) AS oldest, MAX(last_seen) AS newest FROM peers",
    "context": "SELECT COUNT(*) AS n, MIN(last_seen) AS oldest, MAX(last_seen) AS newest FROM context",
}


def stats():
    """Row counts, time span and file size, for the Diagnostics page."""
    result = {"path": config.DB_PATH, "size_bytes": None, "tables": {}}
    try:
        result["size_bytes"] = sum(
            os.path.getsize(config.DB_PATH + suffix)
            for suffix in ("", "-wal", "-shm") if os.path.exists(config.DB_PATH + suffix)
        )
    except OSError:
        pass
    with connect() as conn:
        for table, sql in STATS_QUERIES.items():
            result["tables"][table] = dict(conn.execute(sql).fetchone())
    return result


def known_users():
    with connect() as conn:
        return [r[0] for r in conn.execute("SELECT DISTINCT user FROM context WHERE user != ''").fetchall()]
