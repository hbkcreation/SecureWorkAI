"""Offscreen desktop walk-through. Screenshots are optional, all data is disposable."""
import os
from pathlib import Path
import time
from unittest.mock import patch
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtWidgets import QApplication
from PySide6.QtCore import QThreadPool
from app.main import SecureWorkApplication, NetworkMonitor, USBAdapterChecker
from app.security.auth import LocalAccountStore
from app.database.console import Console
from test_administration import AdminFixture, PASSWORD


class DesktopJourney(AdminFixture):
    def wait(self, condition):
        deadline = time.monotonic()+20
        while not condition():
            self.qt.processEvents()
            time.sleep(.01)
            self.assertLess(time.monotonic(), deadline)
        self.qt.processEvents()

    def capture(self, widget, key):
        if os.environ.get("SW_ACADEMIC_CAPTURE") == "1":
            end = time.monotonic()+.35
            self.wait(lambda: time.monotonic() > end)
            target = Path("academic_deliverables/screenshots")
            target.mkdir(exist_ok=True,parents=True)
            self.assertTrue(widget.grab().save(str(target/(key+".png"))))

    def test_real_dashboard(self):
        self.qt = QApplication.instance() or QApplication([])
        from PySide6.QtGui import QFontDatabase, QFont
        from app.ui import theme
        if os.environ.get("SW_ACADEMIC_CAPTURE") == "1":
            for name in ("segoeui","segoeuib","seguisb","seguiemj","seguisym"):
                QFontDatabase.addApplicationFont(f"C:/Windows/Fonts/{name}.ttf")
            self.qt.setFont(QFont("Segoe UI",10))
            theme.apply("light", save=False)
        c = Console(self.identity,self.actor)
        self.identity.create_user(self.actor,"Reader",PASSWORD)
        c.devices.register_device(self.actor,{"windows_pnp":"LAB-1"},classification="network_adapter")
        c.ops.create_rule_alert("PORT_SCAN","critical","Training alert","Synthetic metadata",
                                "192.0.2.1","198.51.100.4",time.time())
        self.service.backup(self.actor)
        with patch.object(NetworkMonitor,"discover_interfaces",return_value=[]), patch.object(
                USBAdapterChecker,"_enumerate_windows_adapters",return_value=[]):
            app = SecureWorkApplication(self.qt,self.path,LocalAccountStore(self.root/"accounts.json"),
                                        self.root/"config",self.root/"models")
            login = app.login_window
            try:
                login.show()
                self.capture(login,"login")
                for username in ("Admin","Reader"):
                    login.username.setText(username)
                    login.password.setText(PASSWORD)
                    login._login()
                    dash = app.dashboard_window
                    self.assertTrue(dash.isVisible())
                    self.assertFalse(login.password.text())
                    self.wait(lambda: not dash._network_action_busy and not dash._health_job)
                    if username=="Admin":
                        self.assertIn("Critical 1",dash.health_summary.text())
                        self.assertEqual(dash.kpi_ml.value.text(),"Disabled")
                        self.assertIn("Database ok",dash.health_summary.text())
                        self.assertNotIn("none verified",dash.health_summary.text())
                        dash.resize(1440,960)
                        self.capture(dash,"overview")
                        dash._show_page(5)
                        self.assertEqual(dash.pages.currentIndex(),5)
                        dash._show_page(7)
                        panel=dash.database_panel
                        self.wait(lambda: not panel.job)
                        self.assertEqual(panel.views.count(),21)
                        for view in ("Devices","Alerts","Backups","Roles"):
                            panel.views.setCurrentText(view)
                            self.wait(lambda: not panel.job)
                            self.assertTrue(panel.rows,view)
                            self.capture(dash,view.lower())
                        dash.resize(1100,720)
                    else:
                        self.assertFalse(dash._nav_buttons[7].isEnabled())
                        dash._show_page(7)
                        self.assertEqual(dash.pages.currentIndex(),0)
                        self.assertFalse(dash.health_refresh.isEnabled())
                    app.logout()
                    self.assertIsNone(app.identity_session)
            finally:
                app.shutdown()
                login.close()
                self.assertTrue(QThreadPool.globalInstance().waitForDone(20000))
                self.qt.processEvents()
