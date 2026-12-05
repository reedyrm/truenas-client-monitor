import gzip

import pytest

from app import config, lookups as lk

OUI = """Registry,Assignment,Organization Name,Organization Address
MA-L,001A2B,"Example Media, Inc.",Somewhere
MA-L,286FB9,Nokia Shanghai Bell Co.  Ltd.,Address
"""


@pytest.fixture
def fresh(tmp_path, monkeypatch):
    monkeypatch.setattr(config, "DB_PATH", str(tmp_path / "monitor.db"))
    return lk.Lookups()


def test_mac_helpers():
    assert lk.normalize_mac("00:1a:2b:3c:4d:5e") == "001A2B3C4D5E"
    assert lk.normalize_mac("001a.2b3c.4d5e") == "001A2B3C4D5E"
    assert lk.normalize_mac("nope") is None
    assert lk.is_randomized_mac("06:5e:91:00:00:77")
    assert lk.is_randomized_mac("da:a1:19:00:00:01")
    assert not lk.is_randomized_mac("00:1a:2b:00:00:01")
    assert lk.parse_oui_csv(OUI) == {"001A2B": "Example Media, Inc.", "286FB9": "Nokia Shanghai Bell Co. Ltd."}


def test_vendor_lookup_from_files(fresh, tmp_path):
    ref = tmp_path / "reference"
    ref.mkdir()
    (ref / "oui-MA-L.csv").write_text(OUI)
    (ref / "oui-MA-S.csv").write_text("Registry,Assignment,Organization Name\nMA-S,001A2B3C4,Tiny Maker\n")
    fresh.load()
    assert fresh.vendor("00:1a:2b:00:00:01") == "Example Media, Inc."
    assert fresh.vendor("00:1a:2b:3c:40:01") == "Tiny Maker"
    assert fresh.vendor("06:5e:91:00:00:77") == lk.PRIVATE_MAC
    assert fresh.vendor("00:00:00:00:00:01") is None
    assert fresh.vendor(None) is None


def test_geo_skips_private_and_missing_db(fresh):
    assert lk.is_public_ip("8.8.8.8") and not lk.is_public_ip("192.168.1.5") and not lk.is_public_ip("x")
    assert fresh.geo("192.168.1.5") is None
    assert fresh.geo("8.8.8.8") is None  # no database downloaded
    peer = fresh.enrich({"ip": "8.8.8.8", "mac": None})
    assert peer["country"] is None and peer["org"] is None and peer["vendor"] is None


def test_refresh_downloads_and_falls_back_a_month(fresh, monkeypatch):
    calls = []

    def fake_download(url):
        calls.append(url)
        if "oui" in url:
            return ("Registry,Assignment,Organization Name\n" + "".join(f"MA-L,{i:06X},Org {i}\n" for i in range(200))).encode()
        if lk._month(0) in url:
            raise OSError("404")
        return gzip.compress(b"not really an mmdb")

    monkeypatch.setattr(lk, "_download", fake_download)
    assert fresh.refresh()
    assert any(lk._month(1) in u for u in calls)
    assert fresh.snapshot()["mac_vendors"]["entries"] == 200
    assert fresh.snapshot()["country"]["error"]  # the fake file can't be opened
    calls.clear()
    assert not fresh.refresh()  # everything is fresh now
    assert calls == []


def test_download_refuses_plain_http():
    with pytest.raises(ValueError):
        lk._download("http://example.com/x")
