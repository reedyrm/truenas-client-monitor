import time

import pytest

from app import config, db


@pytest.fixture(autouse=True)
def temp_db(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "test.db"))
    db.init()


def test_traffic_accumulates_and_queries():
    now = int(time.time()) // 60 * 60
    rows = [
        (now, "10.0.0.5", "inbound", "tcp", 445, "SMB file sharing", 1000, 100),
        (now, "10.0.0.6", "inbound", "tcp", 2049, "NFS", 500, 50),
        (now - 120, "203.0.113.1", "outbound", "tcp", 443, "HTTPS", 10, 20),
    ]
    db.add_traffic(rows)
    db.add_traffic([(now, "10.0.0.5", "inbound", "tcp", 445, "SMB file sharing", 1000, 100)])
    db.touch_peers({"10.0.0.5": "aa:bb", "10.0.0.6": None}, now)
    db.set_alias("10.0.0.5", "Laptop")
    db.add_context([("10.0.0.5", "smb", "media", "alex")], now)

    s = db.summary(1, "inbound")
    assert (s["to_peer"], s["from_peer"], s["peers"]) == (2500, 250, 2)
    assert s["top_service"]["service"] == "SMB file sharing"

    peers = db.peers(1, "inbound")
    assert [p["ip"] for p in peers] == ["10.0.0.5", "10.0.0.6"]
    assert peers[0]["alias"] == "Laptop" and peers[0]["mac"] == "aa:bb"
    assert peers[0]["context"][0]["detail"] == "media"

    assert db.services(1, "outbound") == [{"service": "HTTPS", "to_peer": 10, "from_peer": 20}]

    ts = db.timeseries(1, "inbound")
    assert ts["bucket_seconds"] == 60
    assert len(ts["buckets"]) == 60
    laptop = next(x for x in ts["series"] if x["key"] == "10.0.0.5")
    assert laptop["label"] == "Laptop"
    assert sum(laptop["values"]) * 60 == pytest.approx(2200)

    per_peer = db.timeseries(1, "inbound", peer="10.0.0.6")
    assert {x["key"] for x in per_peer["series"]} == {"to_peer", "from_peer"}


def test_timeseries_folds_extra_peers_into_other():
    now = int(time.time()) // 60 * 60
    db.add_traffic([(now, f"10.0.0.{i}", "inbound", "tcp", 445, "SMB", 100 * i, 0) for i in range(1, 9)])
    ts = db.timeseries(1, "inbound", top=5)
    keys = [x["key"] for x in ts["series"]]
    assert keys[-1] == "__other__" and len(keys) == 6


def test_bucket_sizes():
    assert db.bucket_seconds(1) == 60
    assert db.bucket_seconds(24) == 900
    assert db.bucket_seconds(168) == 7200
    assert db.bucket_seconds(720) == 21600
