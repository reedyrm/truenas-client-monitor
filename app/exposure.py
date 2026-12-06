"""Which clients reach the NAS from the internet, and which services they use."""

from collections import defaultdict

from . import collector, db
from .lookups import is_public_ip, lookups


def is_internet_peer(ip, mac, nets):
    """True when an inbound client is on the internet rather than on a network the NAS is attached to.

    A client counts as "from the internet" only if all three hold:
    - its address is public (not private, CGNAT, link-local and so on)
    - it isn't inside a subnet configured on one of the NAS's own interfaces (LAN devices can have
      public IPv6 addresses)
    - the NAS hasn't seen a MAC address for it (a MAC means it's on the same local network)
    """
    if mac:
        return False
    # Demo mode only: lookups.overrides holds the simulated remote hosts, which use documentation
    # addresses that ipaddress (correctly) doesn't treat as public.
    if not (is_public_ip(ip) or ip in lookups.overrides):
        return False
    return not (nets and nets.is_connected(ip))


def current_nets():
    with collector.state.lock:
        return collector.state.nets


def flag_peers(peers):
    """Adds `internet` to inbound peer dicts in place."""
    nets = current_nets()
    for p in peers:
        p["internet"] = is_internet_peer(p.get("ip") or "", p.get("mac"), nets)
    return peers


def report(hours):
    """Services reached by internet clients in the last `hours`."""
    nets = current_nets()
    rows = db.inbound_peer_services(hours)
    clients = {}
    services = {}
    for r in rows:
        ip = r["peer_ip"]
        if ip not in clients:
            if not is_internet_peer(ip, r["mac"], nets):
                clients[ip] = None
                continue
            clients[ip] = lookups.enrich({"ip": ip, "mac": None, "alias": r["alias"], "hostname": r["hostname"]})
        client = clients[ip]
        if client is None:
            continue
        key = (r["service"], r["proto"], r["port"])
        s = services.setdefault(key, {
            "service": r["service"], "proto": r["proto"], "port": r["port"],
            "to_peer": 0, "from_peer": 0, "last_seen": 0, "_clients": set(),
            "_countries": defaultdict(int), "_orgs": defaultdict(int),
        })
        s["to_peer"] += r["to_peer"]
        s["from_peer"] += r["from_peer"]
        s["last_seen"] = max(s["last_seen"], r["last_ts"] or 0)
        if ip not in s["_clients"]:
            s["_clients"].add(ip)
            if client.get("country_name"):
                s["_countries"][client["country_name"]] += 1
            if client.get("org"):
                s["_orgs"][client["org"]] += 1

    result = []
    for s in services.values():
        result.append({
            "service": s["service"], "proto": s["proto"], "port": s["port"],
            "clients": len(s["_clients"]), "to_peer": s["to_peer"], "from_peer": s["from_peer"],
            "last_seen": s["last_seen"],
            "countries": sorted(s["_countries"], key=lambda k: -s["_countries"][k]),
            "companies": sorted(s["_orgs"], key=lambda k: -s["_orgs"][k]),
        })
    result.sort(key=lambda s: s["to_peer"] + s["from_peer"], reverse=True)
    internet = [c for c in clients.values() if c]
    return {"internet_clients": len(internet), "services": result}
