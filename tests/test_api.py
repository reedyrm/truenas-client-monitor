import time

import pytest
from fastapi.testclient import TestClient

from app import collector, config, db, diagnostics, main

REAL_START = collector.start


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "api.db"))
    monkeypatch.setattr(collector, "start", lambda: None)
    with TestClient(main.app) as c:
        yield c


def test_endpoints_and_diagnostics(client):
    now = int(time.time()) // 60 * 60
    db.add_traffic([(now, "192.168.1.31", "inbound", "tcp", 445, "SMB file sharing", 1000, 100)])
    db.touch_peers({"192.168.1.31": "00:1a:2b:00:00:31"}, now)
    db.add_context([("192.168.1.31", "smb", "projects (/mnt/tank/projects)", "alex")], now)
    db.add_dataset_io([(now, "tank/projects", "192.168.1.31", 900, 80), (now, "tank/projects", "", 50, 0)])

    peers = client.get("/api/peers?hours=1").json()
    assert peers[0]["mac"] == "00:1a:2b:00:00:31" and "vendor" in peers[0] and "country" in peers[0]

    ds = client.get("/api/datasets?hours=1").json()
    assert ds[0]["dataset"] == "tank/projects" and ds[0]["nread"] == 950
    assert ds[0]["clients"][0]["ip"] == "192.168.1.31"
    assert ds[0]["unattributed"] == {"nread": 50, "nwritten": 0}
    assert client.get("/api/datasets?hours=1&peer=192.168.1.31").json() == [
        {"dataset": "tank/projects", "nread": 900, "nwritten": 80}]

    report = client.get("/api/diagnostics").json()
    names = [c["name"] for c in report["checks"]]
    assert "TrueNAS API" in names and "Database" in names
    assert report["settings"]["TRUENAS_API_KEY"] in ("set", "not set")
    assert client.get("/diagnostics").status_code == 200


def test_redaction(client):
    now = int(time.time())
    db.add_context([("192.168.1.31", "smb", "projects", "alex")], now)
    collector.state.hostname = "mynas"
    data = {"hostname": "mynas", "checks": [{"detail": "peer 192.168.1.31 user alex mac 00:1a:2b:00:00:31 on mynas",
                                             "data": {"other": "192.168.1.31", "v6": "fe80::1", "time": "12:30:45"}}]}
    out = diagnostics.redact(data)
    text = str(out)
    for secret in ("192.168.1.31", "alex", "00:1a:2b", "mynas", "fe80::1"):
        assert secret not in text
    assert out["checks"][0]["data"]["other"] == "<ip-1>"
    assert out["checks"][0]["data"]["time"] == "12:30:45"



def test_reverse_dns_setting(client, monkeypatch):
    monkeypatch.setattr(config, "REVERSE_DNS", False)
    assert client.get("/api/diagnostics").json()["settings"]["REVERSE_DNS"] is False
    assert client.get("/api/status").json()["reverse_dns"] is False

    started = []

    class FakeThread:
        def __init__(self, target, **_):
            self.target = target

        def start(self):
            started.append(self.target.__name__)

    monkeypatch.setattr(collector.threading, "Thread", FakeThread)
    monkeypatch.setattr(config, "DEMO", False)
    monkeypatch.setattr(config, "LOOKUPS", False)
    REAL_START()
    assert "resolver_loop" not in started and "traffic_loop" in started
    started.clear()
    monkeypatch.setattr(config, "REVERSE_DNS", True)
    REAL_START()
    assert "resolver_loop" in started


def test_fastapi_telemetry_is_off(monkeypatch):
    monkeypatch.setenv("FASTAPI_OTEL_AUTO_CONFIGURE", "true")
    cfg = main.app._telemetry
    assert not any(cfg[k] for k in ("tracing", "metrics", "logs", "operation_spans", "auto_configure"))


def test_pages_bust_stale_assets(client, monkeypatch):
    monkeypatch.setattr(config, "APP_VERSION", "1.0.1+abc")
    for path in ("/", "/diagnostics"):
        r = client.get(path)
        assert r.headers["cache-control"] == "no-cache"
        assert '/static/app.css?v=1.0.1%2Babc"' in r.text and '/static/app.css"' not in r.text
    assert client.get("/static/app.css").headers["cache-control"] == "no-cache"
