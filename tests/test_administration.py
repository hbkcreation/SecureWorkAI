from concurrent.futures import ThreadPoolExecutor
import tempfile
import unittest
from unittest.mock import patch
from pathlib import Path
from app.database.administration import Administration, Scheduler
from app.database.manager import BackupError, DatabaseError, database_connection, _maintenance_marker
from app.database.recovery import restore, exclusive
from app.security.identity import IdentityService, AuthorizationError, migrate_legacy_accounts
from app.security.auth import LocalAccountStore
from test_event_store import make_event

PASSWORD = "Temp-only-Admin-2026!"


class AdminFixture(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.path = self.root / "events.db"
        source = LocalAccountStore(self.root / "accounts.json")
        source.provision("Admin", PASSWORD)
        migrate_legacy_accounts(self.path, account_store=source, administrator_username="Admin")
        self.identity = IdentityService(self.path)
        self.actor = self.identity.login("Admin", PASSWORD).session
        self.service = Administration(self.identity)


class MaintenanceTests(AdminFixture):
    def test_schedule_overlap_missed_and_shutdown(self):
        s = self.service
        self.assertFalse(s.settings(self.actor)["backup_enabled"])
        s.schedule(self.actor, True, 3)
        with ThreadPoolExecutor(3) as pool:
            list(pool.map(lambda _: s._tick(), range(3)))
        self.assertEqual(len(s.backups(self.actor, "scheduled")), 1)
        self.assertTrue(s.settings(self.actor)["last_success"])
        worker = Scheduler(self.identity)
        worker.worker.start()
        worker.close()
        self.assertFalse(worker.worker.is_alive())

    def test_failure_and_corruption(self):
        s = self.service
        b = s.backup(self.actor)
        b.path.write_bytes(b"corrupt")
        with self.assertRaises(DatabaseError):
            s.verify(self.actor, b.backup_id)
        with patch("app.database.manager._write_backup", side_effect=BackupError("failed")):
            with self.assertRaises(BackupError):
                s.backup(self.actor)
        self.assertEqual(s.settings(self.actor)["last_failure"], "BackupError")

    def test_open_alert_protection_and_rollback(self):
        from app.security.security_operations import SecurityOperationsService
        ops = SecurityOperationsService(self.path, self.identity)
        s = self.service
        for key in ("keep", "remove"):
            event = s.manager.store.save_event(make_event(key, "2001-01-01T00:00:00+00:00"))
            if key == "keep":
                ops.create_alert(self.actor, event, "Review", "high")
        s.configure(self.actor, {"security_events": 1, "intrusion_alerts": 1})
        plan = s.preview(self.actor)
        self.assertEqual(plan["counts"]["security_events"], 1)
        with self.assertRaises(AuthorizationError):
            s.apply(self.actor, plan, password=PASSWORD)
        with self.assertRaises(ValueError):
            s.apply(self.actor, dict(plan, fingerprint="changed"), password=PASSWORD, confirm=True)
        self.assertEqual(s.manager.health()["events"], 2)
        s.apply(self.actor, plan, password=PASSWORD, confirm=True)
        self.assertEqual(s.manager.store.get_recent_events()[0].flow_id, "keep")
        self.assertEqual(s.manager.health()["events"], 1)

    def test_automatic_cleanup_requires_consent(self):
        s = self.service
        with self.assertRaises(AuthorizationError):
            s.configure(self.actor, {"device_activity": 5}, automatic=True)
        s.configure(self.actor, {"device_activity": 5}, automatic=True, password=PASSWORD, confirm=True)
        with database_connection(self.path) as db, db:
            db.execute("UPDATE maintenance_settings SET next_cleanup='2000'")
        s._tick()
        self.assertGreater(s.settings(self.actor)["next_cleanup"], "2000")

    def test_interruption_exclusive_and_expired_access(self):
        with exclusive(self.path):
            with self.assertRaises(DatabaseError):
                with exclusive(self.path):
                    self.fail()
        marker = _maintenance_marker(self.path)
        marker.touch()
        with self.assertRaises(DatabaseError):
            self.service.backup(self.actor)
        self.assertTrue(marker.exists())
        marker.unlink()
        self.identity.logout(self.actor)
        with self.assertRaises(AuthorizationError):
            self.service.backup(self.actor)

    def test_restore_invalidates_tokens(self):
        b = self.service.backup(self.actor)
        restore(self.identity, self.actor, b.backup_id, PASSWORD, "RESTORE")
        self.assertFalse(self.identity.session_is_valid(self.actor))
        self.path.rename(self.root / "closed.db")
