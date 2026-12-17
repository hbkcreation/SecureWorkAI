import os
import secrets

import pytest
from fastapi.testclient import TestClient

from team.api import bootstrap, create_app, digest
from team.store import Store, uid


@pytest.fixture
def lab(tmp_path):
    url = os.environ.get("SW_TEST_EMPTY_PG")
    if url:
        import psycopg

        dbname = "lab" + uid()
        with psycopg.connect(url, autocommit=True) as db:
            db.execute("CREATE DATABASE " + dbname)
        url = url.rsplit("/", 1)[0] + "/" + dbname
    db = Store(url or tmp_path / "lab.db")
    db.initialize()
    pw, dev = secrets.token_hex(15), secrets.token_hex(32)
    bootstrap(db, "admin", pw, dev)
    api = TestClient(create_app(db))

    def call(op, **fields):
        return api.post("/v2/" + op, json={"device": dev, **fields}).json()

    a = call("login", user="admin", password=pw)["access"]
    return db, pw, dev, call, a


def test_accounts(lab):
    db, pw, dev, c, a = lab
    assert "error" in c("create", id="sam", role="employee", password="short", access=a)
    assert c("role", id="Sales", access=a) == {}
    assert c("create", id="sam", role="sales", password=pw, access=a) == {}
    b = c("login", user="SAM", password=pw)["access"]
    assert "people" not in c("state", access=b)
    assert "error" in c("disable", id="admin", access=b)
    assert c("disable", id="sam", access=a) == {}
    assert "error" in c("state", access=b)
    assert "error" in c("login", user="sam", password=pw)
    assert "error" in c("disable", id="admin", access=a)
    for _ in range(5):
        assert "error" in c("login", user="admin", password="bad")
    assert "error" in c("login", user="admin", password=pw)
    with db.tx() as t:
        assert t.one("SELECT password_hash FROM sw_people WHERE name='sam'")[
            "password_hash"
        ].startswith("$argon2id$")
        assert not t.one("SELECT id FROM sw_sessions WHERE access_hash=?", a)


def test_enrollment(lab):
    db, pw, dev, c, a = lab
    other = secrets.token_hex(32)
    login = dict(user="admin", password=pw, device=other, label="pc2")
    assert "error" in c("login", **login)
    assert any(
        d["id"] == digest(other) and d["approved"] == 0
        for d in c("state", access=a)["devices"]
    )
    assert c("approve", id=digest(other), access=a) == {}
    b = c("login", **login)["access"]
    assert "error" in c("state", access=b)
    assert c("state", access=b, device=other)["user"] == "admin"
    assert c("block", id=digest(other), access=a) == {}
    assert "error" in c("state", access=b, device=other)
    assert "error" in c("login", **login)


def test_launch(lab, tmp_path, monkeypatch):
    from team.policy import open_item, reviewed

    db, pw, dev, c, a = lab
    c("create", access=a, id="sam", password=pw, role="employee")
    b = c("login", user="sam", password=pw)["access"]
    exe = tmp_path / "sample.exe"
    exe.write_bytes(b"MZsample")
    with reviewed(exe) as sha:
        fields = dict(label="Editor", target=sha, role="employee", kind="app")
    assert "error" in c("grant", access=b, **fields)
    assert c("grant", access=a, **fields) == {}
    item = c("state", access=b)["workspace"][0]
    assert "error" in c("authorize", access=a, id=item["id"], target=sha)

    class Client:
        def request(self, op, **kw):
            return c(op, access=b, **kw)

    calls = []
    monkeypatch.setattr(
        "team.policy.subprocess.Popen", lambda args, **kw: calls.append(args)
    )
    open_item(Client(), item, exe)
    exe.write_bytes(b"MZmodified")
    with pytest.raises(PermissionError):
        open_item(Client(), item, exe)
    assert calls == [[str(exe)]]
    assert c("remove", access=a, id=item["id"]) == {}
    assert "error" in c("authorize", access=b, id=item["id"], target=sha)
    for url in (
        "file:///C:/",
        "http://example.org",
        "https://x@y",
        "https://x y",
        "javascript:foo",
    ):
        assert "error" in c(
            "grant", access=a, kind="site", target=url, label="Docs", role="employee"
        )
    assert (
        c(
            "grant",
            access=a,
            kind="site",
            target="https://example.org/docs",
            label="Docs",
            role="employee",
        )
        == {}
    )


def test_presence(lab):
    db, pw, dev, c, a = lab
    first = c("state", access=a)
    assert first["sessions"][0]["device"] == digest(dev)
    assert "signed in" in str(first["history"])
    assert c("logout", access=a) == {}
    assert "error" in c("state", access=a)


def test_alerts(lab):
    db, pw, dev, c, a = lab
    c("create", id="worker", role="employee", password=pw, access=a)
    b = c("login", user="worker", password=pw)["access"]
    fields = dict(
        packets="321",
        flows="12",
        drops="1",
        low="0",
        medium="1",
        high="1",
        critical="0",
    )
    assert "error" in c("summary", access=b, **dict(fields, flows="-1"))
    assert c("summary", access=b, **fields) == {}
    report = c("state", access=a)
    assert report["metrics"][0]["packets"] == 321
    alert = report["alerts"][0]
    assert alert["severity"] == "high" and alert["person"] == "worker"
    assert "error" in c("resolve", access=b, id=alert["id"])
    for action in ("acknowledge", "resolve"):
        assert c(action, access=a, id=alert["id"]) == {}
    assert c("state", access=a)["alerts"][0]["status"] == "resolved"


def test_local_summary(tmp_path):
    from app.security.auth import LocalAccountStore
    from app.security.identity import migrate_legacy_accounts
    from team.ids import snapshot

    path = tmp_path / "events.db"
    legacy = LocalAccountStore(tmp_path / "accounts.json")
    pw = secrets.token_hex(16) + "!A9"
    legacy.provision("local.admin", pw)
    migrate_legacy_accounts(
        path, account_store=legacy, administrator_username="local.admin"
    )
    with pytest.raises(PermissionError):
        snapshot(path, "local.admin", "wrong")
    result = snapshot(path, "local.admin", pw)
    assert len(result) == 7 and set(result.values()) == {"0"}


def test_refresh_and_revoke(lab):
    db, pw, dev, c, a = lab
    session = c("login", user="admin", password=pw)
    new = c("refresh", refresh=session["refresh"])
    assert new["session"] == session["session"] and session["refresh"] != new["refresh"]
    assert "error" in c("state", access=session["access"])
    assert "error" in c("refresh", refresh=session["refresh"])
    assert c("revoke", id=new["session"], access=a) == {}
    assert "error" in c("state", access=new["access"])
    assert "error" in c("refresh", refresh=new["refresh"])


def test_password_and_expiry(lab):
    db, pw, dev, c, a = lab
    new = secrets.token_hex(20)
    b = c("login", user="admin", password=pw)
    assert c("password", current=pw, password=new, access=a) == {}
    assert "error" in c("refresh", refresh=b["refresh"])
    assert "error" in c("login", user="admin", password=pw)
    d = c("login", user="admin", password=new)
    with db.tx() as t:
        t.run("UPDATE sw_sessions SET expires=0")
    assert "error" in c("refresh", refresh=d["refresh"])
    assert "error" in c("state", access=a)
