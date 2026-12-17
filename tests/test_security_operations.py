import tempfile
import unittest
from pathlib import Path
from contextlib import closing
import sqlite3
from argon2 import PasswordHasher
from app.database.manager import initialize_database, database_connection
from app.security.identity import IdentityService, AuthorizationError
from app.security.security_operations import SecurityOperationsService
from app.security.event_store import SecurityEventStore
from test_event_store import make_event


class SecurityOperationsTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.path = Path(self.temp.name) / "ops.sqlite"
        initialize_database(self.path)
        self.identity = IdentityService(self.path)
        hasher = PasswordHasher()
        with database_connection(self.path) as db, db:
            for username, role in (("admin", "administrator"), ("analyst", "security_analyst"), ("reader", "standard_user")):
                user_id = db.execute("INSERT INTO users(username,normalized_username,password_hash,status,created_at_utc,updated_at_utc,password_changed_at_utc) VALUES(?,?,?,'active','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00','2026-01-01T00:00:00+00:00')", (username, username, hasher.hash("Synthetic-test-password-123!"))).lastrowid
                db.execute("INSERT INTO user_roles(user_id,role_id,granted_at_utc) SELECT ?,role_id,'2026-01-01T00:00:00+00:00' FROM roles WHERE role_key=?", (user_id, role))
        self.analyst = self.identity.login("analyst", "Synthetic-test-password-123!").session
        self.reader = self.identity.login("reader", "Synthetic-test-password-123!").session
        self.admin = self.identity.login("admin", "Synthetic-test-password-123!").session
        self.ops = SecurityOperationsService(self.path, self.identity)
        self.event_id = SecurityEventStore(self.path).save_event(make_event("test-flow", "2026-11-01T00:00:00+00:00"))

    def tearDown(self):
        self.temp.cleanup()

    def test_alert_lifecycle_assignment_notes_and_history(self):
        alert_id = self.ops.create_alert(self.analyst, self.event_id, "Port scan signal", "high")
        self.ops.assign_alert(self.analyst, alert_id, self.analyst.user_id)
        self.ops.add_note(self.analyst, alert_id, "Reviewed source and escalated for triage")
        self.ops.transition_alert(self.analyst, alert_id, "acknowledged")
        self.ops.transition_alert(self.analyst, alert_id, "investigation")
        self.ops.transition_alert(self.analyst, alert_id, "resolved", "Reviewed and contained")
        self.assertEqual(self.ops.list_alerts(self.analyst)[0]["status"], "resolved")
        self.assertEqual(len(self.ops.alert_history(self.analyst, alert_id)["notes"]), 1)
        with self.assertRaises(ValueError):
            self.ops.transition_alert(self.analyst, alert_id, "false_positive", "second terminal action")

    def test_rbac_and_event_filters_and_audit(self):
        self.ops.create_alert(self.analyst, self.event_id, "Review", "medium")
        self.assertEqual(len(self.ops.search_events(self.analyst, severity="HIGH")), 0)
        self.assertEqual(len(self.ops.search_events(self.analyst, query="test-flow")), 1)
        with self.assertRaises(AuthorizationError):
            self.ops.transition_alert(self.reader, 1, "acknowledged")
        with self.assertRaises(AuthorizationError):
            self.ops.search_audit(self.reader)
        self.assertTrue(self.ops.search_audit(self.admin))
        actions = {row[3] for row in self.ops.search_audit(self.admin)}
        self.assertIn("authentication_success", actions)

    def test_notification_deduplication_and_parameterized_search(self):
        alert_id = self.ops.create_alert(self.analyst, self.event_id, "Review", "low")
        first = self.ops.record_notification(alert_id, "email", "queued", "alert:1:email")
        second = self.ops.record_notification(alert_id, "email", "queued", "alert:1:email")
        self.assertIsNotNone(first)
        self.assertIsNone(second)
        self.assertEqual(self.ops.search_events(self.analyst, query="%' OR 1=1 --"), ())

    def test_v4_preserves_legacy_event_and_has_metadata_constraints(self):
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT id,flow_id,event_uid,detection_method FROM security_events WHERE id=?", (self.event_id,)).fetchone()
            self.assertEqual(row[:2], (self.event_id, "test-flow"))
            self.assertTrue(row[2])
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 5)
            self.assertIn("intrusion_alerts", {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")})

    def test_qualified_ids_detection_creates_one_event_and_alert_with_provenance(self):
        from dataclasses import replace
        event = replace(make_event("qualified-flow", "2026-11-02T00:00:00+00:00"),
                        severity="SUSPICIOUS", attack_probability=0.97)
        store = SecurityEventStore(self.path)
        event_id = store.save_detection_event(event)
        self.assertEqual(store.save_detection_event(event), event_id)
        with closing(sqlite3.connect(self.path)) as db:
            details = db.execute("SELECT event_source,detection_method,attack_probability FROM security_events WHERE id=?", (event_id,)).fetchone()
            alerts = db.execute("SELECT count(*) FROM intrusion_alerts WHERE event_id=?", (event_id,)).fetchone()[0]
        self.assertEqual(details, ("ids", "ml_qualified", 0.97))
        self.assertEqual(alerts, 1)

    def test_rule_alert_records_only_observed_rule_fields_and_deduplicates(self):
        values = ("PORT_SCAN", "high", "Port scan detected", "20 distinct ports", "192.0.2.10", "192.0.2.20", 1793500000.0)
        first = self.ops.create_rule_alert(*values)
        self.assertIsNotNone(first)
        self.assertIsNone(self.ops.create_rule_alert(*values))
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT event_id,source_type,rule_id,description FROM intrusion_alerts WHERE alert_id=?", (first,)).fetchone()
        self.assertEqual(row, (None, "rule", "PORT_SCAN", "20 distinct ports"))

    def test_rule_email_delivery_history_tracks_attempt_and_acceptance(self):
        from app.security.remediation import AlertInfo
        info = AlertInfo("PORT_SCAN", "high", "Port scan", "Measured rule result", "192.0.2.30", "192.0.2.40", 1793500060.0)
        alert_id = self.ops.create_rule_alert(info.kind, info.severity, info.title, info.detail, info.source, info.target, info.timestamp)
        self.assertIsNotNone(alert_id)
        self.ops.record_rule_email_delivery(info, "queued", 0)
        self.ops.record_rule_email_delivery(info, "attempted", 1)
        self.ops.record_rule_email_delivery(info, "accepted", 1)
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT delivery_status,attempt_count,diagnostic_code FROM alert_notifications WHERE alert_id=?", (alert_id,)).fetchone()
        self.assertEqual(row, ("accepted", 1, None))


if __name__ == "__main__":
    unittest.main()
