INBOUND = {
    ("tcp", 445): "SMB file sharing",
    ("tcp", 139): "SMB (NetBIOS)",
    ("udp", 137): "NetBIOS name service",
    ("udp", 138): "NetBIOS datagram",
    ("tcp", 2049): "NFS",
    ("udp", 2049): "NFS",
    ("tcp", 111): "NFS portmapper",
    ("udp", 111): "NFS portmapper",
    ("tcp", 3260): "iSCSI",
    ("tcp", 22): "SSH / SFTP",
    ("tcp", 21): "FTP",
    ("tcp", 873): "rsync",
    ("tcp", 80): "TrueNAS web UI (HTTP)",
    ("tcp", 443): "TrueNAS web UI (HTTPS)",
    ("tcp", 548): "AFP",
    ("udp", 53): "DNS",
    ("tcp", 53): "DNS",
    ("udp", 123): "NTP",
    ("udp", 161): "SNMP",
    ("udp", 5353): "mDNS",
    ("udp", 3702): "WS-Discovery",
    ("tcp", 5357): "WS-Discovery",
    ("tcp", 32400): "Plex",
    ("tcp", 8096): "Jellyfin",
    ("tcp", 8920): "Jellyfin (HTTPS)",
}

OUTBOUND = {
    443: "HTTPS (updates, cloud sync, apps)",
    80: "HTTP",
    53: "DNS",
    123: "NTP",
    22: "SSH / replication",
    25: "Email",
    465: "Email",
    587: "Email",
    445: "SMB (NAS as client)",
    2049: "NFS (NAS as client)",
    3260: "iSCSI (NAS as initiator)",
}

EPHEMERAL_START = 32768


def label(direction, proto, port, app_ports, app=None):
    """app: the app whose container made or served the connection, when known."""
    if app:
        return f"App: {app}"
    if direction == "inbound":
        app = app_ports.get((proto, port))
        if app:
            return f"App: {app}"
        known = INBOUND.get((proto, port))
        if known:
            return known
    else:
        known = OUTBOUND.get(port)
        if known:
            return known
    if port >= EPHEMERAL_START:
        return "Other (high ports)"
    return f"{proto.upper()} {port}"
