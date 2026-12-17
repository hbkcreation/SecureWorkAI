import json
import secrets
import socket
import ssl
import threading
import time

from team.client import Client, Refused, enroll
from team.server import certificate, server, setup


def exercise(root, url=""):
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    pw = secrets.token_hex(20)
    public = setup(root, "127.0.0.1", port, "operator", pw, url)
    assert set(json.loads(public.read_text())) == {"host", "port", "certificate"}
    svc = server(root, url)
    thread = threading.Thread(target=svc.run, daemon=True)
    thread.start()
    try:
        for i in range(150):
            if svc.started:
                break
            time.sleep(0.05)
        assert svc.started
        admin = Client(root / "Client")
        admin.request("login", user="operator", password=pw)
        admin.request("create", id="first", password=pw, role="employee")
        enroll(root / "other", public)
        worker = Client(root / "other")

        def denied(op, **args):
            try:
                worker.request(op, **args)
            except Refused:
                return
            raise AssertionError(op)

        denied("login", user="first", password=pw)
        admin.request("approve", id=worker.device_id)
        worker.request("login", user="first", password=pw)
        assert not worker.request("state")["workspace"]
        denied("disable", id="operator")
        admin.request(
            "grant",
            role="employee",
            label="Docs",
            kind="site",
            target="https://example.org",
        )
        worker.next_rotation = 0
        item = worker.request("state")["workspace"][0]
        fields = {"id": item["id"], "target": item["target"]}
        assert worker.request("authorize", **fields)["grant"] == item
        admin.request("remove", id=item["id"])
        denied("authorize", **fields)
        listing = admin.request("state")
        assert len(listing["sessions"]) == 2 and listing["alerts"]
        admin.request("revoke", id=worker.request("state")["session"])
        denied("state")
        bad = json.loads(public.read_text())
        bad["certificate"] = certificate("127.0.0.1")[0]
        wrong = root / "wrong.json"
        wrong.write_text(json.dumps(bad))
        enroll(root / "wrong", wrong)
        try:
            Client(root / "wrong").request("state")
        except ssl.SSLError:
            pass
        else:
            raise AssertionError("Wrong certificate accepted")
    finally:
        svc.should_exit = True
        thread.join(10)
        assert not thread.is_alive()
    try:
        admin.request("state")
    except OSError:
        pass
    else:
        raise AssertionError("Offline should deny")
