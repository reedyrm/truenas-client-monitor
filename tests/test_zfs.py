from app import zfs
from app.flows import Flow

OBJSET = """47 1 0x01 7 2160 13785829290 3215993064633
name                            type data
dataset_name                    7    tank/media
writes                          4    1520
nwritten                        4    13158528
reads                           4    40455
nread                           4    1033428316
nunlinks                        4    248
nunlinked                       4    248
"""


def test_parse_objset_and_read_kstats(tmp_path):
    assert zfs.parse_objset(OBJSET) == ("tank/media", 1033428316, 13158528)
    assert zfs.parse_objset("garbage") is None
    pool = tmp_path / "tank"
    pool.mkdir()
    (pool / "objset-0x36").write_text(OBJSET)
    (pool / "objset-0x37").write_text(OBJSET.replace("tank/media", "tank/home"))
    (pool / "io").write_text("not an objset")
    assert zfs.read_kstats(str(tmp_path)) == {"tank/media": (1033428316, 13158528), "tank/home": (1033428316, 13158528)}


def test_counter_deltas_baseline_new_and_reset():
    d = zfs.CounterDeltas()
    assert d.update({"a": (100, 10)}) == {}
    assert d.update({"a": (150, 10), "b": (5, 5)}) == {"a": (50, 0)}
    assert d.update({"a": (20, 30), "b": (5, 5)}) == {"a": (20, 20)}


def test_path_mapping():
    datasets = ["tank", "tank/media", "tank/media/movies", "tank2/media"]
    assert zfs.path_to_dataset("/mnt/tank/media/movies/2024", datasets) == "tank/media/movies"
    assert zfs.path_to_dataset("/mnt/tank/media/tv", datasets) == "tank/media"
    assert zfs.path_to_dataset("/mnt/tank2/media/", datasets) == "tank2/media"
    assert zfs.path_to_dataset("/mnt/other", datasets) is None
    assert zfs.datasets_under("/mnt/tank/media", datasets) == {"tank/media", "tank/media/movies"}
    sessions = [("10.0.0.5", "smb", "/mnt/tank/media"), ("10.0.0.6", "nfs", None), ("10.0.0.7", "smb", None)]
    m = zfs.session_map(sessions, ["/mnt/tank2/media"], datasets)
    assert m["tank/media"] == {"10.0.0.5"} and m["tank/media/movies"] == {"10.0.0.5"}
    assert m["tank2/media"] == {"10.0.0.6"}
    assert "tank" not in m


def test_attribution_splits_by_traffic_and_caps():
    deltas = [
        (Flow("k1", "tcp", "inbound", "10.0.0.5", 445, 3000, 100), 3000, 100),
        (Flow("k2", "tcp", "inbound", "10.0.0.6", 445, 1000, 0), 1000, 0),
        (Flow("k3", "tcp", "inbound", "10.0.0.5", 32400, 9999, 0), 9999, 0),  # not a file service
    ]
    peer_bytes = zfs.file_service_bytes(deltas)
    assert dict(peer_bytes) == {"10.0.0.5": [3000, 100], "10.0.0.6": [1000, 0]}
    rows = zfs.attribute(
        {"tank/media": (4000, 500), "tank/apps": (700, 0)},
        {"tank/media": {"10.0.0.5", "10.0.0.6"}},
        peer_bytes,
    )
    got = {(d, ip): (r, w) for d, ip, r, w in rows}
    assert got[("tank/media", "10.0.0.5")] == (3000, 100)
    assert got[("tank/media", "10.0.0.6")] == (1000, 0)
    assert got[("tank/media", "")] == (0, 400)  # writes beyond what clients sent stay unattributed
    assert got[("tank/apps", "")] == (700, 0)
    assert sum(r for (d, _), (r, _) in got.items() if d == "tank/media") == 4000
