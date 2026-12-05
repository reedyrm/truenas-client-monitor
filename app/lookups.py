"""Offline lookups: device maker from a MAC address, and company and country for public IPs.

The reference files are free downloads kept in the data volume and refreshed monthly:
- MAC makers: the IEEE public registry (MA-L, MA-M and MA-S assignments).
- Company (network owner) and country: DB-IP Lite, CC BY 4.0, https://db-ip.com

Every lookup is done locally. No device or IP address is ever sent to an outside service.
"""

import csv
import datetime as dt
import gzip
import io
import ipaddress
import logging
import os
import threading
import time
import urllib.request

import maxminddb

from . import config

log = logging.getLogger("lookups")

OUI_SOURCES = {
    "MA-L": "https://standards-oui.ieee.org/oui/oui.csv",
    "MA-M": "https://standards-oui.ieee.org/oui28/mam.csv",
    "MA-S": "https://standards-oui.ieee.org/oui36/oui36.csv",
}
DBIP_URL = "https://download.db-ip.com/free/dbip-{kind}-lite-{month}.mmdb.gz"
MAX_AGE = 30 * 86400
RETRY_AFTER = 6 * 3600
USER_AGENT = "truenas-client-monitor (+https://github.com/reedyrm/truenas-client-monitor)"
PRIVATE_MAC = "Private (randomized) address"


def ref_dir():
    return os.path.join(os.path.dirname(config.DB_PATH) or ".", "reference")


def normalize_mac(mac):
    if not isinstance(mac, str):
        return None
    digits = "".join(c for c in mac if c.isalnum()).upper()
    if len(digits) != 12 or any(c not in "0123456789ABCDEF" for c in digits):
        return None
    return digits


def is_randomized_mac(mac):
    """Locally administered addresses (second hex digit 2, 6, A or E), used by phones and laptops for privacy."""
    digits = normalize_mac(mac)
    return bool(digits) and int(digits[1], 16) & 0x2 == 0x2


def parse_oui_csv(text):
    """IEEE registry CSV -> {hex prefix: organization}. Prefixes are 6, 7 or 9 hex digits."""
    vendors = {}
    for row in csv.DictReader(io.StringIO(text)):
        prefix = (row.get("Assignment") or "").strip().upper()
        org = " ".join((row.get("Organization Name") or "").split())
        if prefix and org and len(prefix) in (6, 7, 9):
            vendors[prefix] = org
    return vendors


def is_public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


def _month(offset=0):
    today = dt.date.today().replace(day=1)
    year, month = today.year, today.month - offset
    while month < 1:
        year, month = year - 1, month + 12
    return f"{year:04d}-{month:02d}"


def _download(url):
    if not url.startswith("https://"):
        raise ValueError("only https downloads are allowed")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    with urllib.request.urlopen(request, timeout=120) as response:  # nosec B310  # fixed https URLs only
        return response.read()


def _write_atomic(path, data):
    tmp = path + ".tmp"
    with open(tmp, "wb") as f:
        f.write(data)
    os.replace(tmp, path)


class Lookups:
    def __init__(self):
        self.lock = threading.Lock()
        self.vendors = {}
        self.readers = {}
        self.status = {
            "mac_vendors": {"loaded": False, "entries": 0, "updated": None, "error": None},
            "country": {"loaded": False, "updated": None, "error": None},
            "asn": {"loaded": False, "updated": None, "error": None},
        }
        self.overrides = {}  # demo mode only: ip -> geo dict

    # ---- loading -------------------------------------------------------------

    def _path(self, name):
        return os.path.join(ref_dir(), name)

    def load(self):
        self._load_vendors()
        for kind in ("country", "asn"):
            self._load_mmdb(kind)

    def _load_vendors(self):
        vendors = {}
        for registry in OUI_SOURCES:
            path = self._path(f"oui-{registry}.csv")
            if os.path.exists(path):
                with open(path, encoding="utf-8", errors="replace") as f:
                    vendors.update(parse_oui_csv(f.read()))
        with self.lock:
            self.vendors = vendors
            st = self.status["mac_vendors"]
            st["loaded"], st["entries"] = bool(vendors), len(vendors)
            st["updated"] = self._mtime("oui-MA-L.csv")

    def _load_mmdb(self, kind):
        path = self._path(f"dbip-{kind}.mmdb")
        if not os.path.exists(path):
            return
        try:
            reader = maxminddb.open_database(path)
        except Exception as exc:
            with self.lock:
                self.status[kind]["error"] = f"could not open database: {exc}"
            return
        with self.lock:
            old = self.readers.get(kind)
            self.readers[kind] = reader
            st = self.status[kind]
            st["loaded"], st["error"] = True, None
            st["updated"] = int(reader.metadata().build_epoch)
        if old:
            old.close()

    def _mtime(self, name):
        try:
            return int(os.path.getmtime(self._path(name)))
        except OSError:
            return None

    def _stale(self, name):
        mtime = self._mtime(name)
        return mtime is None or time.time() - mtime > MAX_AGE

    # ---- refreshing ----------------------------------------------------------

    def refresh(self):
        """Download any missing or month-old reference file. Returns True if something changed."""
        os.makedirs(ref_dir(), exist_ok=True)
        changed = False
        for registry, url in OUI_SOURCES.items():
            name = f"oui-{registry}.csv"
            if not self._stale(name):
                continue
            try:
                data = _download(url)
                if len(parse_oui_csv(data.decode("utf-8", errors="replace"))) < 100:
                    raise ValueError("download did not look like the IEEE registry")
                _write_atomic(self._path(name), data)
                changed = True
                with self.lock:
                    self.status["mac_vendors"]["error"] = None
            except Exception as exc:
                log.warning("MAC vendor list %s download failed: %s", registry, exc)
                with self.lock:
                    self.status["mac_vendors"]["error"] = f"{registry}: {exc}"
        for kind in ("country", "asn"):
            name = f"dbip-{kind}.mmdb"
            if not self._stale(name):
                continue
            error = None
            for offset in (0, 1):  # this month's file appears on the 1st; fall back to last month's
                try:
                    data = gzip.decompress(_download(DBIP_URL.format(kind=kind, month=_month(offset))))
                    _write_atomic(self._path(name), data)
                    changed, error = True, None
                    break
                except Exception as exc:
                    error = exc
            if error:
                log.warning("DB-IP %s download failed: %s", kind, error)
                with self.lock:
                    self.status[kind]["error"] = f"download failed: {error}"
        if changed:
            self.load()
        return changed

    def update_loop(self):
        self.load()
        while True:
            try:
                self.refresh()
            except Exception:
                log.exception("reference data refresh failed")
            time.sleep(RETRY_AFTER)

    # ---- lookups -------------------------------------------------------------

    def vendor(self, mac):
        digits = normalize_mac(mac)
        if not digits:
            return None
        if is_randomized_mac(digits):
            return PRIVATE_MAC
        with self.lock:
            vendors = self.vendors
        for length in (9, 7, 6):
            org = vendors.get(digits[:length])
            if org:
                return org
        return None

    def geo(self, ip):
        if ip in self.overrides:
            return dict(self.overrides[ip])
        if not is_public_ip(ip):
            return None
        with self.lock:
            readers = dict(self.readers)
        result = {}
        try:
            if "country" in readers:
                rec = readers["country"].get(ip) or {}
                country = rec.get("country") or {}
                if country.get("iso_code"):
                    result["country"] = country["iso_code"]
                    result["country_name"] = (country.get("names") or {}).get("en") or country["iso_code"]
            if "asn" in readers:
                rec = readers["asn"].get(ip) or {}
                if rec.get("autonomous_system_organization"):
                    result["org"] = rec["autonomous_system_organization"]
                    result["asn"] = rec.get("autonomous_system_number")
        except (ValueError, maxminddb.InvalidDatabaseError) as exc:
            log.debug("geo lookup failed for %s: %s", ip, exc)
        return result or None

    def enrich(self, peer):
        """Adds vendor, org, asn, country and country_name to a peer dict in place."""
        peer["vendor"] = self.vendor(peer.get("mac"))
        peer.update({"org": None, "asn": None, "country": None, "country_name": None})
        geo = self.geo(peer.get("ip") or "")
        if geo:
            peer.update(geo)
        return peer

    def snapshot(self):
        with self.lock:
            return {k: dict(v) for k, v in self.status.items()}


lookups = Lookups()
