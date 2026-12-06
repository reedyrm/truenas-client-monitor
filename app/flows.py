"""Turns kernel connection data (conntrack or ss) into per-peer byte counters."""

import ipaddress
import re
from dataclasses import dataclass, field

INTERNAL_IFACE = re.compile(r"^(docker|br-|veth|cni|flannel|kube|vnet|virbr|lxc|incus|tun|wg)")


@dataclass(frozen=True)
class Flow:
    key: tuple
    proto: str
    direction: str  # "inbound": the peer connected to the NAS; "outbound": the NAS connected to the peer
    peer_ip: str
    port: int  # the NAS service port when inbound, the remote port when outbound
    to_peer: int  # cumulative bytes NAS -> peer
    from_peer: int  # cumulative bytes peer -> NAS
    local_ip: str | None = None  # the NAS-side address: a container's IP when an app made or served the connection


@dataclass
class HostNetworks:
    local_ips: frozenset
    internal_nets: tuple
    connected_nets: tuple = field(default=())  # subnets on the NAS's own (non-container) interfaces

    def is_connected(self, ip):
        """True if ip is on a network the NAS is directly attached to."""
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(addr.version == net.version and addr in net for net in self.connected_nets)

    def is_ignored_peer(self, ip):
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return True
        if addr.is_loopback or addr.is_link_local or addr.is_multicast or addr.is_unspecified:
            return True
        if ip in self.local_ips:
            return True
        return any(addr in net for net in self.internal_nets)


def parse_ip_addr_json(data):
    """Parses `ip -j addr show` output into the host's own addresses and container networks."""
    local, internal, connected = set(), [], []
    for iface in data:
        name = iface.get("ifname", "")
        for info in iface.get("addr_info", []):
            ip = info.get("local")
            if not ip:
                continue
            local.add(ip)
            try:
                net = ipaddress.ip_network(f"{ip}/{info.get('prefixlen', 128 if ':' in ip else 32)}", strict=False)
            except ValueError:
                continue
            if INTERNAL_IFACE.match(name):
                internal.append(net)
            elif not (net.network_address.is_loopback or net.network_address.is_link_local):
                connected.append(net)
    return HostNetworks(frozenset(local), tuple(internal), tuple(connected))


def normalize_ip(value):
    value = value.strip().strip("[]").split("%", 1)[0]
    if value.startswith("::ffff:") and "." in value:
        value = value[7:]
    return value


def _classify(proto, orig, reply, nets):
    osrc, odst, rsrc, rdst = orig.get("src"), orig.get("dst"), reply.get("src"), reply.get("dst")
    if not osrc or not odst:
        return None
    orig_bytes = int(orig.get("bytes", 0))
    reply_bytes = int(reply.get("bytes", 0))
    dport = int(orig.get("dport", 0) or 0)
    if odst in nets.local_ips and osrc not in nets.local_ips:
        if nets.is_ignored_peer(osrc):
            return None
        # With port forwarding to a container (DNAT) the reply comes from the container's address.
        return "inbound", osrc, dport, reply_bytes, orig_bytes, rsrc or odst
    if osrc in nets.local_ips or rdst in nets.local_ips:
        if nets.is_ignored_peer(odst):
            return None
        # A container's outgoing connection keeps its own address as the original source (before NAT).
        return "outbound", odst, dport, orig_bytes, reply_bytes, osrc
    return None


def parse_conntrack(text, nets):
    """Parses `conntrack -L` or /proc/net/nf_conntrack output (needs nf_conntrack_acct=1 for bytes)."""
    flows = []
    for line in text.splitlines():
        parts = line.split()
        if len(parts) < 3 or "src=" not in line:
            continue
        proto = parts[2] if parts[0] in ("ipv4", "ipv6") else parts[0]
        tuples = []
        for token in parts:
            key, sep, value = token.partition("=")
            if not sep:
                continue
            if key == "src":
                tuples.append({})
            if tuples and key in ("src", "dst", "sport", "dport", "bytes"):
                tuples[-1].setdefault(key, normalize_ip(value) if key in ("src", "dst") else value)
        if len(tuples) < 2:
            continue
        result = _classify(proto, tuples[0], tuples[1], nets)
        if not result:
            continue
        direction, peer, port, to_peer, from_peer, local_ip = result
        o = tuples[0]
        key = ("ct", proto, o.get("src"), o.get("sport"), o.get("dst"), o.get("dport"))
        flows.append(Flow(key, proto, direction, peer, port, to_peer, from_peer, local_ip))
    return flows


def _split_endpoint(text):
    host, _, port = text.rpartition(":")
    return normalize_ip(host), int(port) if port.isdigit() else 0


def parse_ss_listening(text):
    ports = set()
    for line in text.splitlines():
        parts = line.split()
        if len(parts) >= 4:
            ports.add(_split_endpoint(parts[3])[1])
    return ports


def parse_ss(text, listening_ports, nets):
    """Parses `ss -tinH state established` output (TCP only, host network namespace only)."""
    flows = []
    current = None
    for line in text.splitlines():
        if not line.strip():
            continue
        if not line[0].isspace():
            parts = line.split()
            current = (parts[-2], parts[-1]) if len(parts) >= 4 else None
            continue
        if not current:
            continue
        local_ip, local_port = _split_endpoint(current[0])
        peer_ip, peer_port = _split_endpoint(current[1])
        current = None
        if nets.is_ignored_peer(peer_ip):
            continue
        stats = dict(re.findall(r"(bytes_sent|bytes_acked|bytes_received):(\d+)", line))
        sent = int(stats.get("bytes_acked") or stats.get("bytes_sent") or 0)
        received = int(stats.get("bytes_received", 0))
        if local_port in listening_ports:
            direction, port = "inbound", local_port
        else:
            direction, port = "outbound", peer_port
        key = ("ss", local_ip, local_port, peer_ip, peer_port)
        flows.append(Flow(key, "tcp", direction, peer_ip, port, sent, received, local_ip))
    return flows


class DeltaTracker:
    """Converts cumulative per-connection counters into bytes moved since the last poll."""

    def __init__(self):
        self._last = None

    def update(self, flows):
        first_poll = self._last is None
        previous = self._last or {}
        current, deltas = {}, []
        for flow in flows:
            current[flow.key] = (flow.to_peer, flow.from_peer)
            if first_poll:
                continue
            before = previous.get(flow.key)
            if before is None:
                d_to, d_from = flow.to_peer, flow.from_peer
            else:
                d_to, d_from = flow.to_peer - before[0], flow.from_peer - before[1]
                if d_to < 0 or d_from < 0:
                    d_to, d_from = flow.to_peer, flow.from_peer
            if d_to or d_from:
                deltas.append((flow, d_to, d_from))
        self._last = current
        return deltas
