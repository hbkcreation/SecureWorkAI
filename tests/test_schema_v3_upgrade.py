import tempfile
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path
from app.database.manager import initialize_database, database_connection
from app.security.event_store import SecurityEventStore
from test_event_store import make_event


class SchemaV3UpgradeTests(unittest.TestCase):
    def test_v3_upgrade_preserves_event_and_adds_v4_tables(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "v3.sqlite"
            store = SecurityEventStore(path)
            store.save_event(make_event("v3-preserved", "2026-11-03T00:00:00+00:00"))
            with database_connection(path) as db, db:
                event = db.execute("SELECT id,flow_id FROM security_events").fetchone()
                db.execute("DROP TRIGGER trg_db_audit_to_audit_records")
                db.execute("DROP TRIGGER trg_security_event_audit")
                for table in ("maintenance_settings","maintenance_history","audit_records", "alert_notifications", "alert_notes", "alert_assignments", "alert_status_history", "intrusion_alerts"):
                    db.execute(f'DROP TABLE "{table}"')
                db.execute("DELETE FROM role_permissions WHERE permission_id IN (SELECT permission_id FROM permissions WHERE permission_key LIKE 'alerts.acknowledge' OR permission_key LIKE 'alerts.assign' OR permission_key LIKE 'alerts.investigate' OR permission_key LIKE 'alerts.resolve' OR permission_key LIKE 'alerts.false_positive' OR permission_key='notifications.manage')")
                db.execute("DELETE FROM permissions WHERE permission_key IN ('alerts.acknowledge','alerts.assign','alerts.investigate','alerts.resolve','alerts.false_positive','notifications.manage')")
                db.execute("DELETE FROM db_migration_history WHERE version>=4")
                for index in ("flow_event", "idx_security_events_uid", "idx_security_events_category_time", "idx_security_events_severity_time"):
                    db.execute(f'DROP INDEX "{index}"')
                for column in ("detection_method", "network_flow_id", "monitoring_session_id", "device_id", "rule_id", "event_source", "category", "event_uid"):
                    db.execute(f'ALTER TABLE security_events DROP COLUMN "{column}"')
                db.execute("PRAGMA user_version=3")
            self.assertEqual(initialize_database(path), 5)
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("SELECT id,flow_id FROM security_events").fetchone(), event)
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                self.assertIn("intrusion_alerts", tables)
                self.assertIn("audit_records", tables)
                self.assertEqual(db.execute("SELECT event_uid,detection_method FROM security_events").fetchone(), (f"legacy-{event[0]}", "legacy"))


if __name__ == "__main__":
    unittest.main()
