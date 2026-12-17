"""Offline checks for dashboard links, authorization and per-SID policy output."""
import json
import secrets
import threading
import socket
import time
from xml.etree import ElementTree as ET

import pytest
from test_team import lab as lab
from team.client import Client, Refused
from team.server import server, setup
from team.staff import PolicyClient, make_xml, validate, plan

SID = "S-1-5-21-123-456-789-1012"


def test_admin_link_permissions(lab):
    db, pw, dev, call, admin = lab
    link = secrets.token_hex(32)
    def fetch():
        return call("pc_rules", device=link, id="admin", report="audit")

    assert "error" in fetch()
    call("create", access=admin, id="worker", password=pw, role="employee")
    user = call("login", user="worker", password=pw)["access"]
    assert "error" in call("pc_link", access=user, id="worker", link=link)
    assert "error" in call("pc_link", access=admin, id="admin", link=link)
    assert call("pc_link", access=admin, id="worker", link=link) == {}
    assert fetch()["grants"] == []
    assert "error" in call("pc_catalog", device=dev, **{"a"*64: "tool.exe"})
    assert "error" in call("pc_catalog", device=link, **{"a"*64: "../tool.exe"})
    assert call("pc_catalog", device=link, **{"a"*64: "tool.exe"}) == {}
    assert not fetch()["grants"]
    assert call("state", access=admin)["catalog"][0]["filename"] == "tool.exe"
    assert "catalog" not in call("state", access=user)
    assert "error" in call("state", device=link, access=link)
    for k, v in [("app", "a" * 64), ("site", "https://example.org/docs")]:
        assert not call("grant", access=admin, role="employee", kind=k, target=v, label="Work")
    assert len(fetch()["grants"]) == 2
    state = call("state", access=admin)
    assert state["people"][-1]["pc_status"] == "audit"
    assert link not in str(state)
    with db.tx() as t:
        assert link not in str(t.all("SELECT * FROM sw_policy_links"))
    call("remove", access=admin, id=state["grants"][0]["id"])
    assert len(fetch()["grants"]) == 1
    call("disable", access=admin, id="worker")
    assert fetch()["grants"] == []
    call("enable", access=admin, id="worker")
    call("role", access=admin, id="finance")
    call("assign", access=admin, id="worker", role="finance")
    assert fetch()["role"] == "finance" and not fetch()["grants"]
    call("pc_link", access=admin, id="worker", link=secrets.token_hex(32))
    assert "error" in fetch()
    assert not call("state",access=admin)["catalog"]
    assert call("pc_unlink", access=admin, id="worker") == {}


def test_compiler_scoping_and_matching():
    site = "https://example.org/docs"
    payload = dict(person="employee", enabled=True, role="staff", grants=[
        dict(kind="app", target="a"*64),dict(kind="site", target=site)])
    policy = validate(payload, "employee")
    entry = dict(digest="a"*64,auth="b"*64,length=4000,path="C:/Program Files/tool.exe")
    item = plan(policy, dict(sid=SID,apps=[entry]), "AuditOnly")
    assert item["missing"] == 0 and item["sites"] == ["https://.example.org:443/docs"]
    root = ET.fromstring(item["xml"])
    assert len(root) == 4
    for collection in root:
        assert collection.get("EnforcementMode") == "AuditOnly"
        assert [(r.get("UserOrGroupSid"),r.get("Action")) for r in collection] == [
            ("S-1-1-0","Allow"),(SID,"Deny")]
    assert root.find(".//FileHash").get("Data") == "0x"+"B"*64
    assert "cmd.exe" not in item["xml"].lower()
    entry["digest"] = "c"*64
    item = plan(policy,dict(sid=SID,apps=[entry]),"Enabled")
    assert item["missing"] == 1 and "FileHash" not in item["xml"]
    for sid in ("S-1-1-0","S-1-5-32-544","S-1-5-21-1-2-3-500","invalid"):
        with pytest.raises(ValueError):
            make_xml(sid,"Enabled",[])
    for invalid in ("*", "https://*","https://host:6", "http://example.org", "cmd.exe"):
        with pytest.raises(ValueError):
            validate(dict(payload,grants=[dict(kind="site",target=invalid)]),"employee")


def test_live_link_transport(tmp_path):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port=sock.getsockname()[1]
    pw = secrets.token_hex(20)
    public = setup(tmp_path, "127.0.0.1", port, "admin", pw)
    svc = server(tmp_path)
    thread = threading.Thread(target=svc.run, daemon=True)
    thread.start()
    try:
        for _ in range(120):
            if svc.started:
                break
            time.sleep(.05)
        assert svc.started
        client = Client(tmp_path/"Client")
        client.request("login", user="admin", password=pw)
        client.request("create", id="worker", password=pw, role="employee")
        key = secrets.token_hex(32)
        link = tmp_path/"staff.json"
        link.write_text(json.dumps(dict(json.loads(public.read_bytes()),person="worker",link=key)))
        remote = PolicyClient(link)
        with pytest.raises(Refused):
            remote.fetch("pending")
        client.request("pc_link",id="worker",link=key)
        assert not remote.fetch("checking")["apps"]
        client.request("grant", kind="site", target="https://example.org",role="employee",label="Test")
        assert remote.fetch("audit")["sites"] == ["https://.example.org:443/"]
        client.request("pc_unlink",id="worker")
        with pytest.raises(Refused):
            remote.fetch("error")
    finally:
        svc.should_exit=True
        thread.join(10)


def test_sync_change_and_no_reapply(monkeypatch):
    from scripts import staff_pc
    from unittest.mock import Mock
    link = Mock()
    policy = dict(apps=["a"*64], sites=[], person="worker", role="finance")
    link.fetch.return_value = policy
    windows = Mock(return_value=dict(sid=SID, apps=[dict(digest="a"*64,auth="b"*64,
                                     length=4000,path="C:/Program Files/Work.exe")]))
    monkeypatch.setattr(staff_pc, "windows", windows)
    answers = iter(["Staff", "ENFORCE"])
    monkeypatch.setattr("builtins.input", lambda *_: next(answers))
    previous = staff_pc.synchronize(link, "Staff", [], "Enforce")
    assert previous[1] == "enforced"
    assert windows.call_count == 2
    assert staff_pc.synchronize(link, "Staff", [], "Enforce", previous) == previous
    assert windows.call_count == 2
    link.fetch.return_value = dict(policy,apps=[])
    staff_pc.synchronize(link, "Staff", [], "Enforce", previous)
    assert windows.call_count == 4
    assert windows.call_args.kwargs["candidate"]["paths"] == []
