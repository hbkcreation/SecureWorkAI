import sys
from pathlib import Path

sys.path.append(str(Path(".venv/Lib/site-packages").resolve()))
import secrets
import socket
import threading
import time

from PySide6.QtWidgets import QApplication

from team.client import enroll
from team.gui import Window
from team.server import server, setup


def test_desktop_pair(tmp_path, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    app = QApplication.instance() or QApplication([])
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
    pw = secrets.token_hex(16)
    public = setup(tmp_path, "127.0.0.1", port, "owner", pw)
    enroll(tmp_path / "staff", public)
    svc = server(tmp_path)
    thread = threading.Thread(target=svc.run, daemon=True)
    thread.start()
    admin = Window(tmp_path / "Client")
    staff = Window(tmp_path / "staff")

    def wait(w):
        deadline = time.monotonic() + 12
        while w.future:
            app.processEvents()
            time.sleep(0.02)
            assert time.monotonic() < deadline

    def sign(w, user):
        w.user.setText(user)
        w.pw.setText(pw)
        w.login()
        wait(w)
        assert not w.pw.text()

    try:
        for i in range(100):
            if svc.started:
                break
            time.sleep(0.05)
        assert svc.started
        for w in (admin, staff):
            w.sync.stop()
            w.show()
        sign(admin, "owner")
        assert "people" in admin.tables
        admin.change("create", id="clerk", password=pw, role="employee")
        wait(admin)
        # Export a private policy link via Qt, post only a selected executable's
        # name and digest and approve it from the admin dashboard.
        from team.staff import PolicyClient
        from PySide6.QtWidgets import QFileDialog
        link_path = tmp_path / "staff-pc.json"
        monkeypatch.setattr(QFileDialog, "getSaveFileName", lambda *a: (str(link_path), "JSON"))
        monkeypatch.setattr(admin, "confirm", lambda *_: True)
        monkeypatch.setattr(admin, "ask", lambda *_: "Work app")
        admin.tables["people"][0].selectRow(next(i for i, row in enumerate(admin.data["people"])
                                                 if row["name"] == "clerk"))
        admin.link_pc()
        wait(admin)
        link = PolicyClient(link_path)
        assert link.fetch("audit")["apps"] == []
        link.request("pc_catalog", **{"a"*64: "Work.exe"})
        admin.refresh()
        wait(admin)
        admin.tables["catalog"][0].selectRow(0)
        admin.allow_from_pc()
        wait(admin)
        assert link.fetch("audit")["apps"] == ["a"*64]
        admin.change("remove", id=admin.data["grants"][0]["id"])
        wait(admin)
        assert not link.fetch("audit")["apps"]
        sign(staff, "clerk")
        assert not staff.data and "approval" in staff.status.text()
        admin.change("approve", id=staff.client.device_id)
        wait(admin)
        sign(staff, "clerk")
        assert list(staff.tables) == ["workspace"]
        admin.change(
            "grant",
            role="employee",
            kind="site",
            label="Docs",
            target="https://example.org",
        )
        wait(admin)
        staff.refresh()
        wait(staff)
        assert staff.tables["workspace"][0].item(0, 0).text() == "Docs"
        admin.change("revoke", id=staff.data["session"])
        wait(admin)
        staff.refresh()
        wait(staff)
        assert not staff.data and staff.form.isVisible()
        admin.logout()
        wait(admin)
        assert not admin.data
    finally:
        staff.close()
        admin.close()
        svc.should_exit = True
        thread.join(10)
