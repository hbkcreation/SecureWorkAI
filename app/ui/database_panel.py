"""Role-aware desktop administration browser and action forms."""
from PySide6.QtCore import QObject, Signal, QRunnable, QThreadPool, Slot, Qt
from PySide6.QtWidgets import (QWidget, QVBoxLayout, QHBoxLayout, QFormLayout, QLabel, QLineEdit,
    QPushButton, QTableWidget, QTableWidgetItem, QAbstractItemView, QComboBox, QMessageBox,
    QDialog, QDialogButtonBox, QPlainTextEdit, QSplitter)
from app.database.console import Console, VIEWS
from app.database.administration import TARGETS
from app.security.identity import AuthorizationError, IdentityError

# Fields after a slash are enumerated choices. A leading * requests a password.
ACTIONS = {
    "Users": {
        "Create user": ("users.manage", "Username", "*New password", "*Your password"),
        "Change status": ("users.manage", "Status/active/inactive", "*Your password"),
        "Grant role": ("roles.manage", "Role/security_analyst/auditor/standard_user/administrator", "*Your password"),
        "Remove role": ("roles.manage", "Role/security_analyst/auditor/standard_user/administrator", "*Your password"),
        "Reset password": ("users.manage", "*New password", "*Your password")},
    "Sessions": {"Revoke": ("users.manage", "*Your password")},
    "Devices": {"Change trust": ("devices.status.manage", "Trust/untrusted/trusted"),
                "Change restriction": ("devices.status.manage", "Restriction/restricted/unrestricted/blocked")},
    "Policies": {"Save policy": ("device_policies.manage", "Policy key", "Target/device/classification/default",
                                  "Target value", "Decision/restrict/block/allow", "Priority", "Enabled/yes/no")},
    "Alerts": {"Assign": ("alerts.assign", "Responder user ID"), "Acknowledge": ("alerts.acknowledge",),
               "Investigate": ("alerts.investigate",), "Add note": ("alerts.investigate", "Note"),
               "Resolve": ("alerts.resolve", "Reason"), "False positive": ("alerts.false_positive", "Reason")},
    "Notifications": {"Email settings": ("notifications.manage",)},
    "Backups": {"Create backup": ("database.backup.create",), "Verify": ("database.backup.create",),
                "Check recovery": ("database.maintenance",),
                "Schedule": ("database.maintenance", "Enabled/no/yes", "Interval hours", "*Your password")},
    "Retention": {"Edit policy": ("database.retention.apply", "Target/"+"/".join(TARGETS),
                                  "Days (0 removes target)", "Automatic cleanup/no/yes", "*Your password"),
                  "Preview": ("database.retention.preview",), "Apply preview": ("database.retention.apply", "*Your password")},
}
GLOBAL = {"Create user", "Save policy", "Create backup", "Schedule", "Edit policy", "Preview", "Apply preview"}
HELP = {
    "Backups": "Check recovery verifies a copy. Close the desktop and run python -m app.database.recovery for offline restore.",
    "Policies": "Saving an existing key replaces its policy. Decisions apply in SecureWork only. Windows device blocking is unavailable.",
    "Devices": "Trust and restriction are application records. See Device activity and Decisions for history.",
    "Roles": "Each row is a granted permission. Manage membership on Users.",
    "Audit": "Local administrators can alter SQLite data. Audit history is read-only here.",
    "Notifications": "SMTP acceptance does not confirm mailbox delivery. Email settings opens Alerts for configuration and test delivery.",
    "Alerts": "Find assignee IDs in Responders. Filter Alert history by alert ID for notes and transitions.",
    "Retention": "Set each target individually. Automatic cleanup applies to all configured targets. Preview before applying.",
    "Health": "Refresh for a new check. Review Maintenance log for operation outcomes.",
}


class Result(QObject):
    ready = Signal(object, object)


class Job(QRunnable):
    def __init__(self, fn):
        super().__init__()
        self.fn = fn
        self.result = Result()

    def run(self):
        try:
            value = self.fn()
        except IdentityError:
            self.result.ready.emit(None, "Permission denied or session expired. Sign in again.")
        except (ValueError, TypeError, KeyError):
            self.result.ready.emit(None, "Invalid input, stale preview or invalid state. Check values and refresh.")
        except Exception:
            self.result.ready.emit(None, "Operation failed. Check database availability and the maintenance log.")
        else:
            self.result.ready.emit(value, None)
        finally:
            self.fn = None


def form(parent, title, fields, values=None):
    dialog = QDialog(parent)
    dialog.setWindowTitle(title)
    layout = QFormLayout(dialog)
    editors = {}
    for spec in fields:
        name, *choices = spec.split("/")
        if choices:
            editor = QComboBox()
            editor.addItems(choices)
        else:
            editor = QLineEdit((values or {}).get(name, ""))
            editor.setMaxLength(4000)
            if name.startswith("*"):
                editor.setEchoMode(QLineEdit.Password)
            if name.endswith("_day"):
                editor.setPlaceholderText("YYYY-MM-DD")
        layout.addRow(name.lstrip("*").replace("_", " "), editor)
        editors[name] = editor
    buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
    buttons.accepted.connect(dialog.accept)
    buttons.rejected.connect(dialog.reject)
    layout.addRow(buttons)
    if not dialog.exec():
        return None
    return {k: e.currentText() if isinstance(e, QComboBox) else e.text() for k,e in editors.items()}


class DatabasePanel(QWidget):
    email_requested = Signal()

    def __init__(self, store, identity_service=None, identity_session=None):
        super().__init__()
        self.console = None
        if identity_service and identity_session and store.database_path == identity_service.database_path:
            self.console = Console(identity_service, identity_session)
        self.pool = QThreadPool(self)
        self.pool.setMaxThreadCount(1)
        self.job = self.plan = None
        self.closed = False
        self.offset = 0
        self.rows, self.filters = [], {}
        layout = QVBoxLayout(self)
        self.status = QLabel("Sign in with database permissions to open this page.")
        self.status.setWordWrap(True)
        self.status.setTextFormat(Qt.PlainText)
        layout.addWidget(self.status)
        self.controls = QWidget()
        bar = QHBoxLayout(self.controls)
        bar.setContentsMargins(0,0,0,0)
        layout.addWidget(self.controls)
        self.views = QComboBox()
        self.views.setAccessibleName("Database section")
        self.views.currentTextChanged.connect(self.changed)
        self.query = QLineEdit()
        self.query.setPlaceholderText("Search this section")
        self.query.setMaxLength(200)
        self.query.returnPressed.connect(self.reset)
        bar.addWidget(self.views)
        bar.addWidget(self.query, 1)
        self.actions = QComboBox()
        self.actions.setAccessibleName("Selected operation")
        for title, slot in (("&Filters", self.filter), ("&Refresh", self.reset)):
            bar.addWidget(self.button(title, slot))
        bar.addWidget(self.actions)
        self.go = self.button("&Run", self.perform)
        bar.addWidget(self.go)
        self.hint = QLabel()
        self.hint.setWordWrap(True)
        layout.addWidget(self.hint)
        splitter = QSplitter(Qt.Vertical)
        self.table = QTableWidget()
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setSelectionMode(QAbstractItemView.SingleSelection)
        self.table.setAlternatingRowColors(True)
        self.table.itemSelectionChanged.connect(self.details)
        self.detail = QPlainTextEdit()
        self.detail.setReadOnly(True)
        splitter.addWidget(self.table)
        splitter.addWidget(self.detail)
        splitter.setSizes([420, 130])
        layout.addWidget(splitter, 1)
        nav = QHBoxLayout()
        self.prev = self.button("&Previous", lambda: self.move(-50))
        self.next = self.button("&Next", lambda: self.move(50))
        nav.addWidget(QLabel(f"Signed in as {identity_session.username}" if self.console else "Database access restricted"),1)
        nav.addWidget(self.prev)
        nav.addWidget(self.next)
        layout.addLayout(nav)
        self.controls.setEnabled(False)
        self.prev.setEnabled(False)
        self.next.setEnabled(False)

    @staticmethod
    def button(title, fn):
        b = QPushButton(title)
        b.clicked.connect(fn)
        return b

    def submit(self, fn, callback):
        if self.job or self.closed or not self.console:
            return
        self.controls.setEnabled(False)
        self.prev.setEnabled(False)
        self.next.setEnabled(False)
        self.status.setText("Working...")
        self.callback = callback
        self.job = Job(fn)
        self.job.result.ready.connect(self.finished, Qt.QueuedConnection)
        self.pool.start(self.job)

    @Slot(object,object)
    def finished(self, data, error):
        self.job = None
        if self.closed:
            return
        self.controls.setEnabled(True)
        if error:
            self.rows = []
            self.table.setRowCount(0)
            self.detail.clear()
            self.status.setText(error)
            return
        self.callback(data)

    def reset(self):
        if not self.console:
            return
        if not self.views.count():
            self.submit(self.console.permissions, self.populate)
            return
        self.offset = 0
        self.move(0)

    def populate(self, permissions):
        self.allowed = permissions
        self.views.blockSignals(True)
        self.views.addItems([k for k,v in VIEWS.items() if v[0] in permissions])
        self.views.blockSignals(False)
        if self.views.count():
            self.changed()
        else:
            self.status.setText("Permission denied. This role has no administration views.")
            self.controls.setEnabled(False)

    def changed(self):
        self.filters = {}
        self.plan = None
        self.query.clear()
        view = self.views.currentText()
        self.hint.setText(HELP.get(view, "Select a row to inspect its details. Dates use UTC."))
        self.actions.clear()
        self.actions.addItems([k for k,v in ACTIONS.get(view, {}).items() if v[0] in self.allowed])
        self.go.setEnabled(bool(self.actions.count()))
        self.actions.setVisible(bool(self.actions.count()))
        self.reset()

    def filter(self):
        _, _, keys, stamp = VIEWS[self.views.currentText()]
        values = form(self, "Exact filters (blank clears)", keys.split()+(["from_day","to_day"] if stamp else []), self.filters)
        if values is not None:
            self.filters = values
            self.reset()

    def move(self, delta):
        self.offset = max(0, self.offset + delta)
        view = self.views.currentText()
        filters = dict(self.filters, search=self.query.text().strip())
        self.submit(lambda: self.console.read(view, filters, self.offset), self.display)

    def display(self, rows):
        self.rows = rows[:50]
        self.table.clear()
        self.detail.clear()
        keys = list(rows[0]) if rows else []
        self.table.setColumnCount(len(keys))
        self.table.setHorizontalHeaderLabels([k.replace("_"," ").title() for k in keys])
        self.table.setRowCount(len(self.rows))
        for i,row in enumerate(self.rows):
            for j,v in enumerate(row.values()):
                self.table.setItem(i,j,QTableWidgetItem(str(v)[:250] if v is not None else ""))
        self.table.resizeColumnsToContents()
        for j in range(len(keys)):
            self.table.setColumnWidth(j,min(340,max(92,self.table.columnWidth(j))))
        self.prev.setEnabled(self.offset > 0)
        self.next.setEnabled(len(rows)>50)
        self.status.setText(f"Page {1+self.offset//50}   |   {len(self.rows)} records" if rows else "No matching records.")
        if self.rows:
            self.table.selectRow(0)

    def details(self):
        index = self.table.currentRow()
        if 0 <= index < len(self.rows):
            self.detail.setPlainText("\n".join(f"{k}    {v}" for k,v in self.rows[index].items()))

    def perform(self):
        view, action = self.views.currentText(), self.actions.currentText()
        if action == "Email settings":
            self.email_requested.emit()
            return
        idx = self.table.currentRow()
        row = self.rows[idx] if 0 <= idx < len(self.rows) else {}
        if action not in GLOBAL and not row:
            self.status.setText("Select a row first.")
            return
        if action == "Apply preview" and not self.plan:
            self.status.setText("Preview retention first.")
            return
        _, *specs = ACTIONS[view][action]
        fields = form(self, action, specs) if specs else {}
        if fields is None:
            return
        if any(not v.strip() for v in fields.values()):
            self.status.setText("Complete every field.")
            return
        if action not in ("Verify", "Check recovery", "Preview"):
            target = "" if action in GLOBAL else str(next(iter(row.values())))
            choices = {k:v for k,v in fields.items() if not k.startswith("*")}
            detail = self.plan if action == "Apply preview" else choices
            if QMessageBox.question(self, action, f"Confirm {action} {target}?\n{detail}",
                                    QMessageBox.Yes | QMessageBox.No, QMessageBox.No) != QMessageBox.Yes:
                return
        self.submit(lambda: self.execute(action, row, fields), self.done)

    def execute(self, action, row, fields):
        c = self.console
        a, i, s, ops = c.actor, c.identity, c.admin, c.ops
        password = fields.pop("*Your password", "")
        if password and action not in ("Apply preview","Reset password","Revoke"):
            if not i.reauthenticate(a, password):
                raise AuthorizationError("Password verification failed")
        v = list(fields.values())
        if action == "Create user":
            i.create_user(a, *v)
        elif action == "Change status":
            i.set_account_status(a, row["user_id"], v[0])
        elif action in ("Grant role", "Remove role"):
            fn = i.assign_role if action == "Grant role" else i.remove_role
            fn(a, row["user_id"], v[0])
        elif action == "Reset password":
            i.reset_password(a, row["user_id"], v[0], actor_password=password)
        elif action == "Revoke":
            c.revoke(row["session_id"], password)
        elif action == "Change trust":
            c.devices.set_device_status(a, row["device_id"], trust_status=v[0])
        elif action == "Change restriction":
            c.devices.set_device_status(a, row["device_id"], restriction_status=v[0])
        elif action == "Save policy":
            c.devices.create_policy(a, *v[:4], priority=int(v[4]), active=v[5]=="yes")
        elif action == "Assign":
            ops.assign_alert(a, row["alert_id"], int(v[0]))
        elif action == "Add note":
            ops.add_note(a, row["alert_id"], v[0])
        elif action == "Create backup":
            s.backup(a)
        elif action in ("Verify","Check recovery"):
            b = s.verify(a, row["backup_id"], readiness=action=="Check recovery")
            return f"Verified {b.backup_id}. Close the desktop before recovery."
        elif action == "Schedule":
            s.schedule(a, v[0]=="yes", int(v[1]))
        elif action == "Edit policy":
            days = s.settings(a)["retention_days"]
            if int(v[1]) == 0:
                days.pop(v[0],None)
            else:
                days[v[0]] = int(v[1])
            s.configure(a, days, automatic=v[2]=="yes", password=password, confirm=True)
        elif action == "Preview":
            return s.preview(a)
        elif action == "Apply preview":
            s.apply(a, self.plan, password=password, confirm=True)
        else:
            status = {"Acknowledge":"acknowledged","Investigate":"investigation",
                      "Resolve":"resolved","False positive":"false_positive"}[action]
            ops.transition_alert(a, row["alert_id"], status, v[0] if v else "")

    def done(self, result):
        self.plan = None
        if isinstance(result, dict):
            self.plan = result
            self.status.setText("Preview only. Review counts before applying.")
            self.detail.setPlainText("\n".join(f"{k}    {v}" for k,v in result.items()))
        elif result:
            self.status.setText(result)
            self.prev.setEnabled(self.offset>0)
            self.next.setEnabled(len(self.rows)==50)
        else:
            self.reset()

    def shutdown(self):
        self.closed = True
        self.pool.waitForDone()
        self.table.clear()
        self.detail.clear()
        self.rows.clear()
        self.job = None
