import ipaddress
import time

import pytest
from fastapi.testclient import TestClient

from app import collector, config, db, exposure, flows, main
from app.lookups import lookups

NETS = flows.parse_ip_addr_json([
    {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
    {"ifname": "enp1s0", "addr_info": [
        {"local": "192.168.1.10", "prefixlen": 24},
        {"local": "2001:db8:abcd:12::10", "prefixlen": 64},
        {"local": "fe80::1", "prefixlen": 64},
    ]},
    {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1", "prefixlen": 16}]},
])


def test_connected_nets_exclude_containers_loopback_and_link_local():
    assert set(NETS.connected_nets) == {ipaddress.ip_network("192.168.1.0/24"),
                                        ipaddress.ip_network("2001:db8:abcd:12::/64")}
    assert NETS.is_connected("192.168.1.50") and NETS.is_connected("2001:db8:abcd:12::99")
    assert not NETS.is_connected("8.8.8.8") and not NETS.is_connected("garbage")


def test_classification(monkeypatch):
    # 2001:db8::/32 is a documentation range (not "public" to ipaddress), so use a real global prefix here.
    lan = flows.parse_ip_addr_json([{"ifname": "eth0", "addr_info": [
        {"local": "192.168.1.10", "prefixlen": 24}, {"local": "2a01:4f8:1:2::10", "prefixlen": 64}]}])
    monkeypatch.setattr(lookups, "overrides", {})
    assert exposure.is_internet_peer("8.8.8.8", None, lan)                      # public IPv4, no MAC
    assert not exposure.is_internet_peer("192.168.1.50", None, lan)             # private IPv4
    assert not exposure.is_internet_peer("100.64.1.2", None, lan)               # CGNAT range is not public
    assert not exposure.is_internet_peer("2a01:4f8:1:2::77", None, lan)         # global IPv6 on the NAS's LAN
    assert exposure.is_internet_peer("2a01:4f8:9:9::77", None, lan)             # global IPv6 elsewhere
    assert not exposure.is_internet_peer("8.8.8.8", "00:1a:2b:00:00:01", lan)   # public IP but seen on the LAN
    assert exposure.is_internet_peer("8.8.8.8", None, None)                     # NAS addresses not read yet


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "x.db"))
    monkeypatch.setattr(collector, "start", lambda: None)
    monkeypatch.setattr(collector.state, "nets", NETS)
    monkeypatch.setattr(lookups, "overrides", {"203.0.113.45": {"country": "US", "country_name": "United States",
                                                                 "org": "Example Home Broadband", "asn": 64503}})
    with TestClient(main.app) as c:
        yield c


def _check(client):
    return next(c for c in client.get("/api/diagnostics").json()["checks"] if c["name"] == "Clients from the internet")


def test_exposure_endpoint_and_peer_flag(client):
    now = int(time.time()) // 60 * 60
    db.add_traffic([
        (now, "203.0.113.45", "inbound", "tcp", 32400, "App: plex", 5000, 300),
        (now - 60, "203.0.113.45", "inbound", "tcp", 32400, "App: plex", 1000, 100),
        (now, "8.8.4.4", "inbound", "tcp", 22, "SSH / SFTP", 10, 20),
        (now, "192.168.1.31", "inbound", "tcp", 445, "SMB file sharing", 9000, 900),
        (now, "8.8.8.8", "inbound", "tcp", 445, "SMB file sharing", 1, 1),  # has a MAC below: on the LAN
        (now, "198.51.100.7", "outbound", "tcp", 443, "HTTPS", 50, 50),
    ])
    db.touch_peers({"203.0.113.45": None, "8.8.4.4": None, "192.168.1.31": "00:1a:2c:00:00:31",
                    "8.8.8.8": "00:1a:2c:00:00:99", "198.51.100.7": None}, now)

    x = client.get("/api/exposure?hours=1").json()
    assert x["internet_clients"] == 2
    plex = next(s for s in x["services"] if s["service"] == "App: plex")
    assert (plex["clients"], plex["to_peer"], plex["from_peer"], plex["port"]) == (1, 6000, 400, 32400)
    assert plex["countries"] == ["United States"] and plex["companies"] == ["Example Home Broadband"]
    assert plex["last_seen"] == now
    assert {s["service"] for s in x["services"]} == {"App: plex", "SSH / SFTP"}
    assert x["services"][0]["service"] == "App: plex"  # sorted by data

    peers = {p["ip"]: p["internet"] for p in client.get("/api/peers?hours=1").json()}
    assert peers == {"203.0.113.45": True, "8.8.4.4": True, "192.168.1.31": False, "8.8.8.8": False}
    assert all(p["internet"] is False for p in client.get("/api/peers?hours=1&direction=outbound").json())

    check = _check(client)
    assert check["status"] == "warn" and "2 clients" in check["detail"] and "App: plex" in check["detail"]


def test_no_internet_clients(client):
    now = int(time.time()) // 60 * 60
    db.add_traffic([(now, "192.168.1.31", "inbound", "tcp", 445, "SMB file sharing", 9000, 900)])
    assert client.get("/api/exposure?hours=1").json() == {"internet_clients": 0, "services": []}
    assert _check(client)["status"] == "ok"
