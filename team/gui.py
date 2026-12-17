"""Foreground client. One request at a time. Only a local click can initiate a launch."""

import json
import re
import socket
import secrets
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import (
    QAbstractItemView,
    QApplication,
    QFileDialog,
    QHBoxLayout,
    QInputDialog,
    QLabel,
    QLineEdit,
    QMessageBox,
    QPushButton,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from .client import Client, Refused, enroll, home, read_profile
from .policy import open_item, reviewed

STYLE = """
QWidget { color:#172b45; background:#f4f7fb; font:10pt 'Segoe UI'; }
QLabel#title { font:600 19pt 'Segoe UI'; color:#133964; }
QLabel#status { color:#005d68; padding:6px; }
QPushButton { background:#2056bd; color:white; border-radius:5px; padding:8px 14px; }
QPushButton:hover { background:#173f8f; }
QPushButton:disabled { background:#8091a9; }
QLineEdit,QTableWidget { background:white; border:1px solid #d5dfe9; padding:6px; border-radius:5px; }
QTableWidget { selection-background-color:#dceaff; selection-color:#133964; }
QHeaderView::section { background:#e3ecf6; padding:8px; border:none; font-weight:600; }
QTabBar::tab { padding:10px 14px; }
QTabBar::tab:selected { color:#1748b1; background:#dceaff; }
"""


def row(layout):
    line = QHBoxLayout()
    layout.addLayout(line)
    return line


def button(layout, text, func):
    b = QPushButton(text)
    b.clicked.connect(lambda: func())
    layout.addWidget(b)
    return b


class Window(QWidget):
    def __init__(self, root=None):
        super().__init__()
        self.root = root or home() / "Client"
        self.setWindowTitle("SecureWork Team")
        self.resize(1130, 660)
        self.setStyleSheet(STYLE)
        body = QVBoxLayout(self)
        body.setContentsMargins(24, 20, 24, 20)
        top = row(body)
        head = QLabel("SecureWork Team")
        head.setObjectName("title")
        top.addWidget(head)
        top.addStretch()
        self.who = QLabel()
        top.addWidget(self.who)
        self.exit_button = button(top, "Sign out", self.logout)
        self.status = QLabel()
        self.status.setWordWrap(True)
        self.status.setObjectName("status")
        body.addWidget(self.status)
        self.form = QWidget()
        login = QVBoxLayout(self.form)
        login.addStretch()
        self.profile = QLabel()
        self.profile.setWordWrap(True)
        login.addWidget(self.profile)
        button(login, "Import server profile", self.join)
        self.user, self.pw = QLineEdit(), QLineEdit()
        self.user.setPlaceholderText("Team username")
        self.pw.setPlaceholderText("Team password")
        self.pw.setEchoMode(QLineEdit.Password)
        login.addWidget(self.user)
        login.addWidget(self.pw)
        login.addWidget(
            QLabel(
                "Signing in shares this device name, session presence and managed launch activity with team administrators."
            )
        )
        button(login, "Sign in", self.login)
        self.pw.returnPressed.connect(self.login)
        login.addStretch()
        body.addWidget(self.form)
        self.tabs = QTabWidget()
        body.addWidget(self.tabs)
        self.pool = ThreadPoolExecutor(1)
        self.future = None
        self.reset(
            "Import the public join.json supplied by your administrator or sign in."
        )
        self.poll = QTimer(self)
        self.poll.timeout.connect(self.tick)
        self.poll.start(80)
        self.sync = QTimer(self)
        self.sync.timeout.connect(self.refresh)
        self.sync.start(5000)

    def reset(self, msg):
        self.client = None
        self.data = {}
        self.tables = {}
        while self.tabs.count():
            self.tabs.widget(0).deleteLater()
            self.tabs.removeTab(0)
        self.tabs.hide()
        self.form.show()
        self.exit_button.hide()
        self.pw.clear()
        self.who.clear()
        self.status.setText(msg)
        try:
            self.client = Client(self.root)
            self.profile.setText(
                f"Server  {self.client.host}:{self.client.port}     •     Client ID  {self.client.device_id}"
            )
        except Exception:
            self.profile.setText("No valid server profile on this Windows account.")

    def join(self):
        path = QFileDialog.getOpenFileName(
            self, "Public server profile", "", "Profile (*.json)"
        )[0]
        if not path:
            return
        try:
            data, pin = read_profile(path)
            if self.confirm(
                f"Server {data['host']}\n{pin}\nDoes this SHA-256 match your administrator's copy?"
            ):
                enroll(self.root, path, pin)
                self.reset("Server profile saved. Sign in to request access.")
        except Exception:
            self.status.setText("Cannot import this profile.")

    def confirm(self, message):
        return (
            QMessageBox.question(
                self,
                "Confirm",
                message,
                QMessageBox.Yes | QMessageBox.No,
                QMessageBox.No,
            )
            == QMessageBox.Yes
        )

    def submit(self, work, success=""):
        if self.future:
            return
        self.success = success
        self.form.setEnabled(False)
        self.exit_button.setEnabled(False)
        self.future = self.pool.submit(work)

    def login(self):
        if not self.client:
            return
        user, pw = self.user.text().strip(), self.pw.text()
        self.pw.clear()
        label = re.sub("[^a-zA-Z0-9.-]", "-", socket.gethostname())[:35]

        def run():
            self.client.request("login", user=user, password=pw, label="pc-" + label)
            return self.client.request("state")

        self.submit(run, "Signed in. Select an approved item to open it.")

    def refresh(self):
        if self.data and not self.future and not QApplication.activeModalWidget():
            self.submit(lambda: self.client.request("state"))

    def tick(self):
        if not self.future or not self.future.done():
            return
        job, self.future = self.future, None
        self.form.setEnabled(True)
        self.exit_button.setEnabled(True)
        try:
            result = job.result()
            if result is None:
                self.reset("Signed out.")
                return
            self.render(result)
            if self.success:
                self.status.setText(self.success)
        except Refused as e:
            if not self.data or str(e) == "Session ended":
                self.reset(str(e))
            else:
                self.status.setText(str(e))
        except Exception:
            self.reset(
                "Connection lost or action failed. Access locked. Check the server, file or certificate and sign in again."
            )

    def logout(self):
        def end():
            self.client.request("logout")

        self.submit(end)

    def closeEvent(self, event):
        if self.future:
            event.ignore()
            self.status.setText("Wait for the current request to finish.")
            return
        if self.data:
            self.pool.submit(self.client.request, "logout")
        self.pool.shutdown(wait=False)
        event.accept()

    def change(self, op, **kwargs):
        def run():
            self.client.request(op, **kwargs)
            return self.client.request("state")

        self.submit(run, "Saved. The current policy applies on the next launch.")

    def tab(self, key, title, columns, actions):
        page = QWidget()
        layout = QVBoxLayout(page)
        t = QTableWidget(0, len(columns))
        t.setHorizontalHeaderLabels([c.replace("_", " ").title() for c in columns])
        t.setEditTriggers(QAbstractItemView.NoEditTriggers)
        t.setSelectionBehavior(QAbstractItemView.SelectRows)
        t.setSelectionMode(QAbstractItemView.SingleSelection)
        t.verticalHeader().hide()
        t.horizontalHeader().setStretchLastSection(True)
        t.setShowGrid(False)
        layout.addWidget(t)
        actions_row = row(layout)
        for text, func in actions:
            button(actions_row, text, lambda f=func: self.invoke(f))
        actions_row.addStretch()
        self.tables[key] = (t, columns)
        self.tabs.addTab(page, title)

    def invoke(self, func):
        if self.future:
            self.status.setText("Sync in progress. Try again shortly.")
            return
        try:
            func()
        except (IndexError, ValueError, OSError, KeyError):
            self.status.setText(
                "Choose a row or check the selected file and try again."
            )

    def selected(self, key):
        idx = self.tables[key][0].currentRow()
        if idx < 0:
            raise IndexError()
        return self.data[key][idx]

    def build(self, admin):
        self.tab(
            "workspace",
            "Workspace",
            ["label", "kind", "target"],
            [
                ("Open selected", self.launch),
                ("Refresh", self.refresh),
                ("Share IDS summary", self.share),
                ("Change password", self.new_password),
            ],
        )
        if not admin:
            return
        self.tab(
            "people",
            "Users",
            ["name", "role", "enabled", "pc_status", "pc_seen"],
            [
                (
                    {
                        "role": "Add role",
                        "assign": "Assign role",
                        "reset": "Reset password",
                        "create": "Add user",
                    }.get(op, op.title()),
                    lambda op=op: self.account(op),
                )
                for op in ["create", "assign", "disable", "enable", "reset", "role"]
            ] + [("Link PC", self.link_pc), ("Unlink", self.unlink_pc)],
        )
        self.tab(
            "devices",
            "Devices",
            ["label", "approved", "created", "id"],
            [
                ("Approve", lambda: self.device("approve")),
                ("Block", lambda: self.device("block")),
            ],
        )
        self.tab(
            "grants",
            "Permissions",
            ["role", "label", "kind", "target"],
            [
                ("Allow app", lambda: self.grant("app")),
                ("Allow website", lambda: self.grant("site")),
                (
                    "Remove",
                    lambda: self.change("remove", id=self.selected("grants")["id"]),
                ),
            ],
        )
        self.tab(
            "catalog", "PC apps", ["person", "role", "filename", "digest"],
            [("Allow for role", self.allow_from_pc)],
        )
        self.tab(
            "sessions",
            "Sessions",
            ["person", "label", "presence", "started", "seen", "expires", "device"],
            [
                (
                    "Revoke session",
                    lambda: self.change("revoke", id=self.selected("sessions")["id"]),
                )
            ],
        )
        self.tab(
            "history", "Activity", ["stamp", "actor", "action", "detail", "device"], []
        )

        self.tab(
            "alerts",
            "Alerts",
            [
                "stamp",
                "severity",
                "category",
                "detail",
                "person",
                "status",
                "owner",
                "device",
            ],
            [
                (
                    "Acknowledge",
                    lambda: self.change(
                        "acknowledge", id=self.selected("alerts")["id"]
                    ),
                ),
                (
                    "Resolve",
                    lambda: self.change("resolve", id=self.selected("alerts")["id"]),
                ),
                ("Save report", self.report),
            ],
        )
        self.tab(
            "metrics",
            "IDS summaries",
            ["person", "packets", "flows", "drops", "updated", "device"],
            [],
        )

    def report(self):
        path = QFileDialog.getSaveFileName(
            self, "Sensitive admin report", "team-report.json", "JSON (*.json)"
        )[0]
        if path:
            Path(path).write_text(
                json.dumps(
                    {
                        k: self.data[k]
                        for k in ("clock", "alerts", "sessions", "history", "metrics")
                    },
                    indent=2,
                )
            )
            self.status.setText("Saved recent records. Keep the report private.")

    def new_password(self):
        old = self.ask("Team", "Current password", True)
        if not old:
            return
        new = self.ask("Team", "New password (12 to 128 characters)", True)
        if not new:
            return
        if new != self.ask("Team", "Repeat new password", True):
            self.status.setText("Passwords did not match.")
            return
        self.change("password", current=old, password=new)

    def share(self):
        from .ids import snapshot

        path = home().parent / "Desktop" / "data" / "security_events.db"
        if not path.is_file():
            self.status.setText(
                "This profile needs the standalone SecureWork AI database for this optional feature."
            )
            return
        if not self.confirm(
            "Send latest packet, flow and drop totals and unresolved rule alert counts once? Local desktop sign-in is required and is recorded locally."
        ):
            return
        user = self.ask("Local desktop", "Standalone username")
        if not user:
            return
        pw = self.ask(
            "Local desktop", "Standalone password (kept on this computer)", True
        )
        if not pw:
            return

        def work():
            try:
                fields = snapshot(path, user, pw)
            except Exception:
                raise Refused(
                    "Check your local login, database version and viewing permissions."
                ) from None
            self.client.request("summary", **fields)
            return self.client.request("state")

        self.submit(work, "Shared counts once. No event contents were sent.")

    def render(self, data):
        if not self.data:
            self.build(data["role"] == "administrator")
        self.form.hide()
        self.exit_button.show()
        self.tabs.show()
        self.who.setText(
            f"{data['user']}   /   {data['role']}     •    Synced {datetime.now():%H:%M:%S}   "
        )

        def identity(d):
            return (d["person"], d["digest"]) if "digest" in d else d.get("id", d.get("name"))

        for key, (table, cols) in self.tables.items():
            old = table.currentRow()
            previous = self.data.get(key, [])
            olditem = previous[old] if 0 <= old < len(previous) else {}
            table.clearSelection()
            table.setCurrentCell(-1, -1)
            table.setRowCount(len(data[key]))
            for i, item in enumerate(data[key]):
                for j, col in enumerate(cols):
                    v = item.get(col)
                    if col == "pc_status" and item.get("pc_seen") and data["clock"] - item["pc_seen"] > 60:
                        v = "Stale (" + v + ")"
                    if col == "presence":
                        v = "Online" if data["clock"] - item["seen"] <= 30 else "Stale"
                    if (
                        col
                        in ("started", "seen", "expires", "stamp", "created", "updated", "pc_seen")
                        and v
                    ):
                        v = datetime.fromtimestamp(v).strftime("%d %b %H:%M:%S")
                    if col == "approved":
                        v = {0: "Pending", 1: "Approved", -1: "Blocked"}[v]
                    if col == "enabled":
                        v = "Yes" if v else "No"
                    cell = QTableWidgetItem(str(v if v is not None else ""))
                    cell.setToolTip(cell.text())
                    table.setItem(i, j, cell)
                if identity(item) and identity(item) == identity(olditem):
                    table.selectRow(i)
            table.resizeColumnsToContents()
        self.data = data

    def ask(self, title, prompt, secret=False):
        text, ok = QInputDialog.getText(
            self, title, prompt, QLineEdit.Password if secret else QLineEdit.Normal
        )
        return text if ok else ""

    def role(self):
        role, ok = QInputDialog.getItem(
            self,
            "Role",
            "Choose a role",
            [r["name"] for r in self.data["roles"]],
            next(
                i for i, r in enumerate(self.data["roles"]) if r["name"] == "employee"
            ),
            False,
        )
        return role if ok else ""

    def account(self, op):
        if op in ("create", "role"):
            target = self.ask(
                "Add", "New username" if op == "create" else "New role name"
            )
        else:
            target = self.selected("people")["name"]
        if not target:
            return
        fields = {"id": target}
        if op in ("create", "assign"):
            fields["role"] = self.role()
            if not fields["role"]:
                return
            if fields["role"] == "administrator" and not self.confirm(
                "Give " + target + " full administrator rights?"
            ):
                return
        if op in ("create", "reset"):
            fields["password"] = self.ask(
                target, "New password (12 to 128 characters)", True
            )
            if not fields["password"]:
                return
        if op in ("enable", "disable") and not self.confirm(
            op.title() + " " + target + "?"
        ):
            return
        self.change(op, **fields)

    def allow_from_pc(self):
        item = self.selected("catalog")
        label = self.ask("Allow staff application", "Display name for " + item["filename"])
        if label and self.confirm(
            f"Allow {item['filename']} for everyone in {item['role']}?\n"
            f"Verify this PC-reported SHA-256 with IT before approving.\n{item['digest']}"
        ):
            self.change("grant", label=label, role=item["role"], kind="app", target=item["digest"])

    def link_pc(self):
        person = self.selected("people")
        target = person["name"]
        if not person["enabled"] or person["role"] == "administrator":
            self.status.setText("Choose an enabled staff user.")
            return
        if not self.confirm(
            f"Link a Windows PC to {target} ({person['role']})?\n"
            "This replaces that user's previous policy link. Keep the file with the PC administrator. "
            "It reads role permissions and reports local status and selected apps. "
            "The staff PC still needs Windows setup."
        ):
            return
        path = QFileDialog.getSaveFileName(self, "Private staff PC link",
                                           f"{target}-pc.json", "JSON (*.json)")[0]
        if not path:
            return
        data, pin = read_profile(self.root / "join.json")
        if pin != self.client.pin:
            raise ValueError("Profile changed")
        secret = secrets.token_hex(32)
        # Never overwrite a working profile or an existing link.
        with Path(path).open("x", encoding="utf8") as f:
            json.dump(dict(data, person=target, link=secret), f)

        def send():
            self.client.request("pc_link", id=target, link=secret)
            return self.client.request("state")

        self.submit(send, f"PC link created. Run Staff PC setup on the other PC. Check server SHA-256 {pin}")

    def unlink_pc(self):
        target = self.selected("people")["name"]
        if self.confirm(f"End policy updates for {target}? The last Windows rules stay until local rollback."):
            self.change("pc_unlink", id=target)

    def device(self, op):
        item = self.selected("devices")
        if self.confirm(
            f"{op.title()}  {item['label']}?\nVerify the client ID first.\n{item['id']}"
        ):
            self.change(op, id=item["id"])

    def choose(self):
        return QFileDialog.getOpenFileName(
            self, "Choose a trusted installed program", "", "Programs (*.exe)"
        )[0]

    def grant(self, kind):
        role = self.role()
        if not role:
            return
        label = self.ask("Permission", "Display name")
        if not label:
            return
        if kind == "app":
            exe = self.choose()
            if not exe:
                return
            with reviewed(exe) as sha:
                target = sha
        else:
            target = self.ask("Website", "HTTPS address (Edge permits this host and path prefix on linked PCs)")
            if target and "://" not in target:
                target = "https://" + target
        if target and self.confirm(f"Allow {label} for {role}?\n{target}"):
            self.change("grant", label=label, role=role, kind=kind, target=target)

    def launch(self):
        item = self.selected("workspace")
        path = None
        if item["kind"] == "app":
            path = self.choose()
            if not path:
                return

        def work():
            open_item(self.client, item, path)
            return self.client.request("state")

        self.submit(work, "Open request sent to Windows.")


def run():
    app = QApplication.instance() or QApplication([])
    window = Window()
    window.show()
    return app.exec()
