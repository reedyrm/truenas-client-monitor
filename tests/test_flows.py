import ipaddress

from app import flows

NETS = flows.HostNetworks(
    frozenset({"192.168.1.10", "172.17.0.1", "127.0.0.1"}),
    (ipaddress.ip_network("172.17.0.0/16"),),
)

CONNTRACK = """\
tcp      6 431999 ESTABLISHED src=192.168.1.50 dst=192.168.1.10 sport=51234 dport=445 packets=10 bytes=1000 src=192.168.1.10 dst=192.168.1.50 sport=445 dport=51234 packets=40 bytes=90000 [ASSURED] mark=0 use=1
tcp      6 86399 ESTABLISHED src=192.168.1.51 dst=192.168.1.10 sport=40000 dport=32400 packets=5 bytes=500 src=172.17.0.5 dst=192.168.1.51 sport=32400 dport=40000 packets=9 bytes=7000 [ASSURED] mark=0 use=1
tcp      6 117 TIME_WAIT src=172.17.0.5 dst=203.0.113.9 sport=33000 dport=443 packets=8 bytes=800 src=203.0.113.9 dst=192.168.1.10 sport=443 dport=33000 packets=12 bytes=12000 [ASSURED] mark=0 use=1
udp      17 29 src=192.168.1.10 dst=192.0.2.53 sport=55555 dport=53 packets=1 bytes=60 src=192.0.2.53 dst=192.168.1.10 sport=53 dport=55555 packets=1 bytes=120 mark=0 use=1
tcp      6 50 ESTABLISHED src=172.17.0.5 dst=172.17.0.1 sport=1000 dport=80 packets=1 bytes=10 src=172.17.0.1 dst=172.17.0.5 sport=80 dport=1000 packets=1 bytes=10 mark=0 use=1
tcp      6 50 ESTABLISHED src=127.0.0.1 dst=127.0.0.1 sport=1000 dport=6000 packets=1 bytes=10 src=127.0.0.1 dst=127.0.0.1 sport=6000 dport=1000 packets=1 bytes=10 mark=0 use=1
"""


def test_conntrack_inbound_outbound_and_filtering():
    result = {(f.peer_ip, f.port): f for f in flows.parse_conntrack(CONNTRACK, NETS)}
    assert set(result) == {("192.168.1.50", 445), ("192.168.1.51", 32400), ("203.0.113.9", 443), ("192.0.2.53", 53)}

    smb = result[("192.168.1.50", 445)]
    assert (smb.direction, smb.to_peer, smb.from_peer) == ("inbound", 90000, 1000)

    app = result[("192.168.1.51", 32400)]
    assert (app.direction, app.to_peer, app.from_peer) == ("inbound", 7000, 500)

    app_out = result[("203.0.113.9", 443)]
    assert (app_out.direction, app_out.to_peer, app_out.from_peer) == ("outbound", 800, 12000)

    dns = result[("192.0.2.53", 53)]
    assert (dns.proto, dns.direction) == ("udp", "outbound")


def test_conntrack_proc_format():
    line = "ipv4     2 tcp      6 300 ESTABLISHED src=192.168.1.50 dst=192.168.1.10 sport=1 dport=2049 packets=1 bytes=10 src=192.168.1.10 dst=192.168.1.50 sport=2049 dport=1 packets=1 bytes=20 [ASSURED] mark=0 zone=0 use=2"
    (flow,) = flows.parse_conntrack(line, NETS)
    assert (flow.proto, flow.port, flow.to_peer, flow.from_peer) == ("tcp", 2049, 20, 10)


SS_LISTEN = """\
LISTEN 0      50           0.0.0.0:445        0.0.0.0:*
LISTEN 0      4096               *:2049             *:*
"""

SS_EST = """\
0      0      192.168.1.10:445     192.168.1.50:51234
\t cubic wscale:8,7 rto:204 rtt:0.5/0.25 bytes_sent:5000 bytes_acked:4800 bytes_received:300 segs_out:10
0      0      [::ffff:192.168.1.10]:2049     [::ffff:192.168.1.60]:700
\t cubic bytes_acked:100 bytes_received:200
0      0      192.168.1.10:41000     198.51.100.7:443
\t cubic bytes_acked:10 bytes_received:999
0      0      127.0.0.1:6000     127.0.0.1:50000
\t cubic bytes_acked:1 bytes_received:1
"""


def test_ss_parsing():
    listening = flows.parse_ss_listening(SS_LISTEN)
    assert listening == {445, 2049}
    result = {(f.peer_ip, f.port): f for f in flows.parse_ss(SS_EST, listening, NETS)}
    assert set(result) == {("192.168.1.50", 445), ("192.168.1.60", 2049), ("198.51.100.7", 443)}
    assert result[("192.168.1.50", 445)].to_peer == 4800
    assert result[("198.51.100.7", 443)].direction == "outbound"


def test_ip_addr_json():
    data = [
        {"ifname": "lo", "addr_info": [{"local": "127.0.0.1", "prefixlen": 8}]},
        {"ifname": "enp1s0", "addr_info": [{"local": "192.168.1.10", "prefixlen": 24}]},
        {"ifname": "docker0", "addr_info": [{"local": "172.17.0.1", "prefixlen": 16}]},
    ]
    nets = flows.parse_ip_addr_json(data)
    assert "192.168.1.10" in nets.local_ips
    assert nets.is_ignored_peer("172.17.0.9")
    assert not nets.is_ignored_peer("192.168.1.50")


def _flow(key, to_peer, from_peer):
    return flows.Flow(key, "tcp", "inbound", "192.168.1.50", 445, to_peer, from_peer)


def test_delta_tracker():
    tracker = flows.DeltaTracker()
    assert tracker.update([_flow("a", 100, 10)]) == []
    deltas = tracker.update([_flow("a", 150, 15), _flow("b", 40, 4)])
    assert [(f.key, t, r) for f, t, r in deltas] == [("a", 50, 5), ("b", 40, 4)]
    deltas = tracker.update([_flow("a", 20, 2)])
    assert [(f.key, t, r) for f, t, r in deltas] == [("a", 20, 2)]
    assert tracker.update([_flow("a", 20, 2)]) == []
