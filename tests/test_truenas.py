from app import services, truenas


def test_extract_ip():
    assert truenas.extract_ip("192.168.1.5") == "192.168.1.5"
    assert truenas.extract_ip("ipv4:192.168.1.5:51234") == "192.168.1.5"
    assert truenas.extract_ip("192.168.1.5:874") == "192.168.1.5"
    assert truenas.extract_ip("ipv6:[fe80::1%eth0]:445") == "fe80::1"
    assert truenas.extract_ip("[::ffff:10.0.0.2]:2049") == "10.0.0.2"
    assert truenas.extract_ip("") is None
    assert truenas.extract_ip(None) is None


def test_parse_smb():
    sessions = [
        {"session_id": "1", "remote_machine": "192.168.1.31", "username": "alex"},
        {"session_id": "2", "hostname": "ipv4:192.168.1.90:5000", "username": "guest"},
    ]
    shares = [
        {"service": "projects", "machine": "192.168.1.31", "session_id": "1"},
        {"service": "IPC$", "machine": "192.168.1.31", "session_id": "1"},
    ]
    entries = truenas.parse_smb(sessions, shares, {"projects": "/mnt/tank/projects"})
    assert ("192.168.1.31", "smb", "projects (/mnt/tank/projects)", "alex") in entries
    assert ("192.168.1.90", "smb", "(connected, no share open)", "guest") in entries
    assert len(entries) == 2


def test_parse_smb_dict_shapes():
    entries = truenas.parse_smb({"1": {"session_id": 1, "remote_machine": "10.0.0.4", "username": "u"}}, None, {})
    assert entries == [("10.0.0.4", "smb", "(connected, no share open)", "u")]


def test_parse_nfs_and_iscsi():
    nfs = truenas.parse_nfs(
        ["192.168.1.42:/mnt/tank/backups"],
        [{"info": {"address": "192.168.1.43:874", "name": "Linux NFSv4.2 host"}}],
    )
    assert ("192.168.1.42", "nfs", "NFSv3 /mnt/tank/backups", "") in nfs
    assert ("192.168.1.43", "nfs", "NFSv4", "Linux NFSv4.2 host") in nfs
    iscsi = truenas.parse_iscsi([{"initiator": "iqn.x", "initiator_addr": "192.168.1.60", "target": "iqn.t:vm"}])
    assert iscsi == [("192.168.1.60", "iscsi", "iqn.t:vm", "iqn.x")]


def test_parse_app_ports_and_labels():
    apps = [{
        "name": "plex",
        "active_workloads": {"used_ports": [
            {"container_port": 32400, "protocol": "tcp", "host_ports": [{"host_port": 32400, "host_ip": "0.0.0.0"}]},
        ]},
    }]
    ports = truenas.parse_app_ports(apps)
    assert ports == {("tcp", 32400): "plex"}
    assert services.label("inbound", "tcp", 32400, ports) == "App: plex"
    assert services.label("inbound", "tcp", 445, ports) == "SMB file sharing"
    assert services.label("inbound", "tcp", 50123, ports) == "Other (high ports)"
    assert services.label("outbound", "tcp", 443, ports).startswith("HTTPS")
    assert services.label("inbound", "tcp", 9999, ports) == "TCP 9999"


def test_entry_paths_context_and_sample():
    assert truenas.entry_path("smb", "media (/mnt/tank/media)") == "/mnt/tank/media"
    assert truenas.entry_path("smb", "(connected, no share open)") is None
    assert truenas.entry_path("nfs", "NFSv3 /mnt/tank/backups") == "/mnt/tank/backups"
    assert truenas.entry_path("nfs", "NFSv4") is None
    ctx = truenas.Context(entries=[("1.2.3.4", "smb", "a (/mnt/p/a)", "u"), ("1.2.3.5", "iscsi", "t", "")])
    assert ctx.sessions == [("1.2.3.4", "smb", "/mnt/p/a")]
    assert truenas.parse_nfs_exports([{"path": "/mnt/p/x", "enabled": True}, {"paths": ["/mnt/p/y"]},
                                      {"path": "/mnt/p/z", "enabled": False}]) == ["/mnt/p/x", "/mnt/p/y"]
    s = truenas.sample([{"name": "x", "api_key": "secret", "nested": {"password": "p"}, "long": "y" * 500}])
    assert s["api_key"] == "(hidden)" and s["nested"]["password"] == "(hidden)" and len(s["long"]) < 210


def test_error_text_is_short():
    from app.truenas import error_text
    err = {"code": -32001, "message": "Method call error",
           "data": {"error": 13, "errname": "EACCES", "reason": "[EACCES] Not authorized", "trace": {"frames": []}}}
    assert error_text(err) == "Not authorized (EACCES)"
    assert error_text({"code": -32601, "message": "Method not found"}) == "Method not found"
    assert error_text("plain") == "plain"


def test_smb_status_hint_names_version():
    from app.diagnostics import smb_status_hint
    hint = smb_status_hint("25.10.1")
    assert "25.10.1" in hint and "full admin" in hint


def _audit(event, ip, ts, user="", share=None, success=True):
    return {"event": event, "address": ip, "message_timestamp": ts, "username": user, "success": success,
            "service_data": {"service": share}, "event_data": {"remoteAddress": f"ipv4:{ip}:50000"}}


def test_parse_smb_audit_users_and_shares():
    from app.truenas import parse_smb_audit
    rows = [  # newest first, as audit.query returns them
        _audit("DISCONNECT", "192.168.1.31", 50, share="old"),
        _audit("CONNECT", "192.168.1.31", 40, user="alex", share="projects"),
        _audit("CONNECT", "192.168.1.31", 30, user="alex", share="old"),
        _audit("AUTHENTICATION", "192.168.1.31", 20, user="alex"),
        _audit("AUTHENTICATION", "192.168.1.40", 25, user="sam"),
        _audit("AUTHENTICATION", "192.168.1.40", 26, user="mallory", success=False),
        _audit("AUTHENTICATION", "192.168.1.99", 10, user="gone"),  # no SMB traffic now
    ]
    entries = parse_smb_audit(rows, {"192.168.1.31", "192.168.1.40"}, {"projects": "/mnt/tank/projects"})
    assert entries == [
        ("192.168.1.31", "smb", "projects (/mnt/tank/projects)", "alex"),
        ("192.168.1.40", "smb", "(signed in, share not in audit log)", "sam"),
    ]
    assert parse_smb_audit(None, {"192.168.1.31"}, {}) == []


def test_audit_query_params_and_sample():
    from app.truenas import audit_query_params, audit_sample
    params = audit_query_params(1_000_000)[0]
    assert params["services"] == ["SMB"] and params["query-options"]["limit"] == 1000
    row = _audit("AUTHENTICATION", "192.168.1.31", 5, user="alex")
    row["event_data"]["workstation"] = "ALEX-PC"
    assert "event_data" not in audit_sample([row]) and audit_sample([row])["username"] == "alex"


class _FakeClient:
    connected = True

    def __init__(self, results):
        self.results, self.called = results, []

    def try_call(self, method, params=None, label=None, sampler=None):
        self.called.append(label or method)
        return self.results.get(label or method)


def test_fetch_context_falls_back_to_audit(monkeypatch):
    from app import config, truenas
    monkeypatch.setattr(config, "AUDIT_LOG", True)
    client = _FakeClient({"audit.query SMB": [_audit("AUTHENTICATION", "192.168.1.31", 5, user="alex")]})
    ctx = truenas.fetch_context(client, {"192.168.1.31"})
    assert ("192.168.1.31", "smb", "(signed in, share not in audit log)", "alex") in ctx.entries

    monkeypatch.setattr(config, "AUDIT_LOG", False)
    client = _FakeClient({})
    truenas.fetch_context(client, {"192.168.1.31"})
    assert "audit.query SMB" not in client.called

    monkeypatch.setattr(config, "AUDIT_LOG", True)
    client = _FakeClient({"smb.status": []})  # smb.status works: no audit query
    truenas.fetch_context(client, {"192.168.1.31"})
    assert "audit.query SMB" not in client.called
