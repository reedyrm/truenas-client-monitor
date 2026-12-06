import ipaddress
import sqlite3

from app import collector, config, db, flows, services, truenas

NETS = flows.HostNetworks(frozenset({"192.168.1.10", "172.16.5.1"}), (ipaddress.ip_network("172.16.5.0/24"),))

CONNTRACK = """\
tcp 6 100 ESTABLISHED src=172.16.5.7 dst=203.0.113.80 sport=40000 dport=51413 packets=1 bytes=5000 src=203.0.113.80 dst=192.168.1.10 sport=51413 dport=40000 packets=1 bytes=700 [ASSURED] mark=0 use=1
tcp 6 100 ESTABLISHED src=192.168.1.10 dst=203.0.113.9 sport=40001 dport=443 packets=1 bytes=100 src=203.0.113.9 dst=192.168.1.10 sport=443 dport=40001 packets=1 bytes=900 [ASSURED] mark=0 use=1
tcp 6 100 ESTABLISHED src=192.168.1.51 dst=192.168.1.10 sport=40002 dport=8080 packets=1 bytes=300 src=172.16.5.7 dst=192.168.1.51 sport=8080 dport=40002 packets=1 bytes=9000 [ASSURED] mark=0 use=1
"""

APPS = [
    {"name": "qbittorrent", "active_workloads": {
        "used_ports": [],
        "networks": [{"Name": "ix-qbittorrent_default", "IPAM": {"Config": [{"Subnet": "172.16.5.0/24", "Gateway": "172.16.5.1"}]}}],
        "container_details": [{"id": "abc", "networks": {"ix-qbittorrent_default": {"IPAddress": "172.16.5.7"}}}],
    }},
    {"name": "shared-a", "active_workloads": {"networks": [{"IPAM": {"Config": [{"Subnet": "172.30.0.0/16"}]}}]}},
    {"name": "shared-b", "active_workloads": {"networks": [{"ipam": {"config": [{"subnet": "172.30.0.0/16"}]}}]}},
    {"name": "lowercase", "active_workloads": {"networks": [{"ipam": {"config": [{"subnet": "172.31.2.0/24"}]}}]}},
    {"name": "no-network", "active_workloads": {}},
]


def test_conntrack_records_the_local_side():
    result = {f.peer_ip: f for f in flows.parse_conntrack(CONNTRACK, NETS)}
    assert result["203.0.113.80"].local_ip == "172.16.5.7"  # the container, before NAT
    assert result["203.0.113.9"].local_ip == "192.168.1.10"  # the NAS itself
    assert result["192.168.1.51"].local_ip == "172.16.5.7"  # port-forwarded to the container


def test_parse_app_networks_and_resolver():
    subnets, addresses = truenas.parse_app_networks(APPS)
    named = {str(net): name for net, name in subnets}
    assert named == {"172.16.5.0/24": "qbittorrent", "172.31.2.0/24": "lowercase"}  # shared subnet left out
    assert addresses == {"172.16.5.7": "qbittorrent"}
    r = truenas.AppResolver(subnets, addresses)
    assert len(r) == 2
    assert r.app_for("172.16.5.7") == "qbittorrent"
    assert r.app_for("172.16.5.99") == "qbittorrent"
    assert r.app_for("172.31.2.3") == "lowercase"
    assert r.app_for("172.30.0.5") is None
    assert r.app_for("192.168.1.10") is None and r.app_for(None) is None and r.app_for("x") is None
    assert truenas.parse_app_networks(None) == ([], {})


def test_aggregate_labels_app_traffic():
    resolver = truenas.AppResolver(*truenas.parse_app_networks(APPS))
    deltas = [(f, f.to_peer, f.from_peer) for f in flows.parse_conntrack(CONNTRACK, NETS)]
    rows = {r[1]: r for r in collector.aggregate(deltas, {}, 120, resolver)}
    assert rows["203.0.113.80"][5] == "App: qbittorrent" and rows["203.0.113.80"][8] == "qbittorrent"
    assert rows["203.0.113.9"][5].startswith("HTTPS") and rows["203.0.113.9"][8] == ""
    assert rows["192.168.1.51"][5] == "App: qbittorrent"  # even though port 8080 isn't in app_ports
    assert services.label("outbound", "tcp", 443, {}, "nextcloud") == "App: nextcloud"


def test_migration_adds_app_column(tmp_path, monkeypatch):
    path = tmp_path / "old.db"
    monkeypatch.setattr(config, "DB_PATH", str(path))
    conn = sqlite3.connect(path)
    conn.executescript("""
        CREATE TABLE traffic (ts INTEGER NOT NULL, peer_ip TEXT NOT NULL, direction TEXT NOT NULL, proto TEXT NOT NULL,
            port INTEGER NOT NULL, service TEXT NOT NULL, to_peer INTEGER NOT NULL DEFAULT 0,
            from_peer INTEGER NOT NULL DEFAULT 0, PRIMARY KEY (ts, peer_ip, direction, proto, port)) WITHOUT ROWID;
        INSERT INTO traffic VALUES (60, '203.0.113.9', 'outbound', 'tcp', 443, 'HTTPS', 10, 20);
    """)
    conn.close()
    db.init()
    db.init()  # idempotent
    db.add_traffic([(60, "203.0.113.9", "outbound", "tcp", 443, "App: x", 5, 5, "x")])
    db.add_traffic([(60, "203.0.113.9", "outbound", "tcp", 443, "HTTPS", 1, 1)])
    with db.connect() as c:
        rows = sorted(tuple(r) for r in c.execute("SELECT app, to_peer, from_peer FROM traffic"))
        tables = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type='table'")}
    assert rows == [("", 11, 21), ("x", 5, 5)]
    assert "traffic_old" not in tables
