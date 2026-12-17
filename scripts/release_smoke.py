"""Run only inside a new disposable installation made by the desktop builder."""
import importlib.metadata
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
import time
from unittest.mock import patch


def smoke(portable=None):
    root = Path.cwd().resolve()
    if (not root.is_relative_to(Path(tempfile.gettempdir()).resolve()) or
            (portable is None and root != Path(__file__).resolve().parents[1]) or not root.name.startswith("sw-smoke-")
            or (root / "data").exists() or any(k.startswith("SECUREWORK_") for k in os.environ)):
        raise RuntimeError("Requires a disposable installation")
    code_root = portable or root
    sys.path.insert(0, str(code_root))
    if portable:
        sys.securework_home = root
        os.environ["SECUREWORK_EVENT_DB_PATH"] = str(root/"data"/"security_events.db")
        os.environ["SECUREWORK_ACCOUNT_STORE_PATH"] = str(root/"data"/"accounts.json")
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    for filename in ("requirements.txt", "requirements-win-cp314-x64.lock"):
        pins = re.findall(r"^([\w.-]+)==([^\s]+)", (code_root/filename).read_text(), re.M)
        assert pins
        for package, version in pins:
            assert importlib.metadata.version(package) == version, package
    import app.main as entry
    from app.database import setup
    from app.database.administration import Administration
    from app.security.test_isolation import in_test_process
    from PySide6.QtCore import QThreadPool, QTimer, QSettings
    assert Path(entry.__file__).resolve().is_relative_to(code_root)
    assert entry.DEFAULT_EVENT_DB_PATH.resolve().parent == root / "data"
    assert not in_test_process()
    QSettings.setDefaultFormat(QSettings.IniFormat)
    QSettings.setPath(QSettings.IniFormat, QSettings.UserScope, str(root))
    secret = secrets.token_urlsafe(24)
    with patch("builtins.input",return_value="Smoke.Admin"), patch("getpass.getpass",return_value=secret):
        assert setup.main() == 0

    errors = []
    result = []

    def fail(*exception):
        errors.append(exception[1])
        if entry.QApplication.instance():
            entry.QApplication.instance().exit(1)

    sys.excepthook = fail

    class Probe(entry.SecureWorkApplication):
        def __init__(self, app):
            super().__init__(app)
            app.setQuitOnLastWindowClosed(False)
            QTimer.singleShot(0,self.verify)

        def verify(self):
            try:
                login = self.login_window
                assert login.isVisible()
                login.username.setText("Smoke.Admin")
                login.password.setText(secret)
                login._login()
                actor = self.identity_session
                dashboard = self.dashboard_window
                assert actor and dashboard.isVisible() and not login.password.text()
                assert self.identity_service.has_permission(actor,"users.manage")
                dashboard._show_page(2)
                assert dashboard.pages.currentIndex() == 2
                dashboard._show_page(7)
                panel = dashboard.database_panel

                def wait_ready():
                    deadline = time.monotonic()+20
                    while panel.job or dashboard._network_action_busy:
                        if time.monotonic() > deadline:
                            raise TimeoutError("Qt worker")
                        self.app.processEvents()
                        time.sleep(.005)
                    assert panel.rows and panel.views.count() == 21

                wait_ready()
                assert dashboard.pages.currentWidget() is panel
                service = Administration(self.identity_service)
                copy = service.backup(actor)
                assert service.verify(actor,copy.backup_id,readiness=True).verified
                for name in ("Users","Health","Backups"):
                    panel.views.setCurrentText(name)
                    wait_ready()
                    assert panel.views.currentText() == name
                from app.security.network_monitor import PacketRecord
                from app.security.rule_ids import RuleBasedIDS
                engine=RuleBasedIDS(scan_ports=2)
                engine.start()
                for n in (80,443):
                    engine.process_packet(PacketRecord(time.time(),"192.0.2.1","198.51.100.4","TCP",5000,n,64))
                assert engine.alert_count == 1 and not dashboard.ids_service.compatibility.live_prediction_enabled
                if portable:
                    from app.ml.live_synthetic import train
                    from app.ml.review import authorized_evaluation
                    fixture = root/"fixture.joblib"
                    train(fixture,root/"fixture.json")
                    assert authorized_evaluation(self.identity_service,actor,fixture,root,True)["test"]==5000
                self.logout()
                assert login.isVisible() and not self.identity_service.session_is_valid(actor)
                assert not dashboard.writer.worker.is_alive() and panel.closed
                result.append(self)
            finally:
                self.app.quit()

    with patch.object(entry,"SecureWorkApplication",Probe), patch.object(entry.SystemProxy,"restore"), \
            patch.object(entry.USBAdapterChecker,"_enumerate_windows_adapters",return_value=[]), \
            patch.object(entry.NetworkMonitor,"discover_interfaces",return_value=[]):
        try:
            status = entry.main()
        finally:
            sys.excepthook = sys.__excepthook__
    if errors:
        raise errors[0]
    assert status == 0 and result and result[0].scheduler is None
    assert QThreadPool.globalInstance().waitForDone(10000)
    print("PASS isolated dependencies, startup, provisioning, login, navigation, admin, backup, logout, shutdown")


if __name__ == "__main__":
    smoke()
