import os
import time
from unittest.mock import patch
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtWidgets import QApplication, QMessageBox
from app.database.console import VIEWS, Console
from app.ui.database_panel import DatabasePanel
from app.security.identity import AuthorizationError
from test_administration import AdminFixture, PASSWORD
from test_event_store import make_event


class ConsoleTests(AdminFixture):
    @classmethod
    def setUpClass(cls):
        cls.app = QApplication.instance() or QApplication([])

    def panel(self, actor):
        panel = DatabasePanel(self.service.manager.store, self.identity, actor)
        self.addCleanup(panel.shutdown)
        panel.reset()
        self.drain(panel)
        return panel

    def drain(self, panel):
        end = time.monotonic()+8
        while panel.job and time.monotonic()<end:
            self.app.processEvents()
            time.sleep(.005)
        self.assertIsNone(panel.job)

    def test_all_pages_and_cleanup(self):
        p = self.panel(self.actor)
        self.assertEqual(p.views.count(), len(VIEWS))
        for name in VIEWS:
            p.views.setCurrentText(name)
            self.drain(p)
            self.assertRegex(p.status.text(), "Page|No matching", name)
            self.assertNotIn("password_hash",str(p.rows))
            self.assertNotIn("token_hash",str(p.rows))
        p.reset()
        p.shutdown()
        self.assertEqual(p.pool.activeThreadCount(),0)

    def test_role_and_expiration(self):
        self.identity.create_user(self.actor,"Member",PASSWORD)
        actor = self.identity.login("Member",PASSWORD).session
        p = self.panel(actor)
        self.assertEqual(p.views.count(),0)
        with self.assertRaises(AuthorizationError):
            p.console.read("Backups")
        p = self.panel(self.actor)
        self.identity.logout(self.actor)
        p.reset()
        self.drain(p)
        self.assertIn("Permission",p.status.text())
        self.assertFalse(p.rows)

    def test_filters_errors_and_empty(self):
        p = self.panel(self.actor)
        p.views.setCurrentText("Events")
        self.drain(p)
        self.assertIn("No matching",p.status.text())
        self.service.manager.store.save_event(make_event("alpha","2026-01-01T00:00:00+00:00"))
        p.filters = {"from_day":"broken"}
        p.reset()
        self.drain(p)
        self.assertIn("Invalid",p.status.text())
        rows = p.console.read("Events",{"from_day":"2026-01-01","event_source":"legacy","search":"alpha"})
        self.assertEqual(len(rows),1)
        with self.assertRaises(ValueError):
            p.console.read("Events",{"arbitrary":"value"})

    def test_confirmations_and_backend(self):
        p = self.panel(self.actor)
        p.views.setCurrentText("Backups")
        self.drain(p)
        n = len(p.rows)
        with patch.object(QMessageBox,"question",return_value=QMessageBox.No):
            p.perform()
        self.assertIsNone(p.job)
        with patch.object(QMessageBox,"question",return_value=QMessageBox.Yes):
            p.perform()
        self.drain(p)
        self.assertEqual(len(p.rows),n+1)
