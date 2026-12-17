"""Isolated device policy and bounded network metadata tests."""
from __future__ import annotations

from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
import sqlite3
import tempfile
import threading
import unittest
from types import SimpleNamespace

from app.database.manager import CURRENT_SCHEMA_VERSION, _apply_v1, _apply_v2, initialize_database
from app.security.auth import LocalAccountStore
from app.security.device_management import DeviceManagementService, NetworkMetadataStore
from app.security.identity import AuthorizationError, IdentityService, migrate_legacy_accounts


ADMIN_PASSWORD = "Synthetic-admin-password-123!"
ANALYST_PASSWORD = "Synthetic-analyst-password-456!"


def flow(flow_id="flow-1", **overrides):
    values = dict(flow_id=flow_id, source_ip="192.0.2.10", destination_ip="198.51.100.8",
                  source_port=43210, destination_port=443, protocol="TCP", packet_count=2,
                  total_bytes=1200, first_seen=1_800_000_000.0, last_seen=1_800_000_002.5,
                  duration=2.5)
    values.update(overrides)
    return SimpleNamespace(**values)


class DeviceNetworkServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="securework-device-network-")
        self.root = Path(self.temp.name)
        self.database = self.root / "security.db"
        self.identity = IdentityService(self.database)
        self.identity.initialize()
        store = LocalAccountStore(self.root / "accounts.json")
        store.provision("Admin.User", ADMIN_PASSWORD)
        store.provision("Analyst", ANALYST_PASSWORD)
        migrate_legacy_accounts(self.database, account_store=store, administrator_username="Admin.User")
        self.admin = self.identity.login("admin.user", ADMIN_PASSWORD).session
        self.analyst = self.identity.login("analyst", ANALYST_PASSWORD).session
        self.identity.assign_role(self.admin, self.analyst.user_id, "security_analyst")
        self.analyst = self.identity.login("analyst", ANALYST_PASSWORD).session
        self.devices = DeviceManagementService(self.database, self.identity)

    def tearDown(self):
        self.temp.cleanup()

    def test_fresh_schema_v3_and_v2_migration_preserves_event(self):
        self.assertEqual(CURRENT_SCHEMA_VERSION, 5)
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 5)
            self.assertTrue({"devices", "device_identifiers", "device_policies", "device_policy_decisions",
                             "device_activity", "monitoring_sessions", "network_flows"}.issubset(
                                 {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}))
            self.assertEqual(db.execute("SELECT count(*) FROM device_policies WHERE policy_key='default_unknown_restrict'").fetchone()[0], 1)

        legacy = self.root / "from-v2.db"
        with closing(sqlite3.connect(legacy)) as db:
            _apply_v1(db)
            _apply_v2(db)
            db.execute("INSERT INTO security_events(timestamp,severity,prediction,source_ip,destination_ip,protocol,flow_duration,packet_count,byte_count,flow_id,message) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                       ("2026-01-01T00:00:00+00:00", "low", "synthetic", "192.0.2.1", "198.51.100.1", "TCP", 1.0, 1, 64, "kept-flow", "payload-free"))
            db.commit()
        self.assertEqual(initialize_database(legacy), 5)
        with closing(sqlite3.connect(legacy)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 5)
            self.assertEqual(db.execute("SELECT flow_id FROM security_events").fetchone()[0], "kept-flow")
            self.assertEqual({row[0] for row in db.execute("SELECT version FROM db_migration_history")}, {1, 2, 3, 4, 5})

    def test_device_registration_hashing_duplicate_lookup_and_history(self):
        raw_id = "USB\\VID_1234&PID_5678\\SYNTHETIC-SERIAL"
        one = self.devices.register_device(self.analyst, {"windows_pnp": raw_id},
                                           classification="network_adapter", display_name="Synthetic adapter")
        two = self.devices.register_device(self.analyst, {"windows_pnp": raw_id},
                                           classification="network_adapter", display_name="Synthetic adapter")
        self.assertEqual(one, two)
        found = self.devices.list_devices(self.analyst, search="synthetic")
        self.assertEqual(len(found), 1)
        self.assertEqual(found[0]["connection_status"], "connected")
        self.assertEqual(self.devices.lookup_device(self.analyst, {"windows_pnp": raw_id})["device_id"], one)
        activity = self.devices.device_history(self.analyst, one)
        self.assertTrue(any(entry["activity_type"] == "registered" for entry in activity))
        with closing(sqlite3.connect(self.database)) as db:
            stored = db.execute("SELECT identifier_hash FROM device_identifiers").fetchone()[0]
            self.assertNotIn(raw_id, stored)
            self.assertEqual(db.execute("SELECT count(*) FROM devices").fetchone()[0], 1)
        self.assertEqual(self.devices.evaluate_device(self.analyst, one).decision, "restrict")

    def test_trust_changes_policy_precedence_and_application_only_enforcement(self):
        device_id = self.devices.register_device(self.admin, {"mac_address": "02:00:00:00:00:01"},
                                                 classification="network_adapter")
        with self.assertRaises(AuthorizationError):
            self.devices.set_device_status(self.analyst, device_id, trust_status="trusted")
        self.devices.set_device_status(self.admin, device_id, trust_status="trusted", restriction_status="unrestricted")
        self.devices.create_policy(self.admin, "allow-adapter", "classification", "network_adapter", "allow", priority=5)
        self.devices.create_policy(self.admin, "block-device", "device", str(device_id), "block", priority=5)
        result = self.devices.evaluate_device(self.admin, device_id)
        self.assertEqual(result.decision, "block")  # equal-priority conflict fails toward restriction
        self.assertEqual(result.enforcement_status, "application_recorded")
        with self.assertRaises(AuthorizationError):
            self.devices.create_policy(self.analyst, "unauthorized", "default", "*", "allow")
        decisions = self.devices.list_policy_decisions(self.admin, device_id=device_id)
        self.assertEqual(decisions[0]["result"], "block")
        self.assertIn("block-device", {item["policy_key"] for item in self.devices.list_policies(self.admin)})
        with closing(sqlite3.connect(self.database)) as db:
            actions = {row[0] for row in db.execute("SELECT action FROM db_audit")}
        self.assertIn("device_status_change", actions)
        self.assertIn("device_policy_create", actions)
        self.assertIn("device_policy_decision", actions)

    def test_connection_activity_history_sql_safety_and_pagination(self):
        device_id = self.devices.register_device(self.analyst, {"application_id": "demo-client-1"})
        self.devices.set_connection(self.analyst, device_id, False)
        self.assertEqual(self.devices.list_devices(self.analyst, search="' OR 1=1 --"), [])
        self.assertEqual(len(self.devices.device_history(self.analyst, device_id, limit=1)), 1)
        self.assertEqual(self.devices.summary(self.analyst)["total"], 1)
        with self.assertRaises(ValueError):
            self.devices.list_devices(self.analyst, limit=501)
        with self.assertRaises(ValueError):
            self.devices.register_device(self.analyst, {"windows_pnp": "x"}, classification="admin")

    def test_unknown_device_uses_seeded_default_restriction(self):
        device_id = self.devices.register_device(self.analyst, {"application_id": "unknown-class-device"})
        decision = self.devices.evaluate_device(self.analyst, device_id)
        self.assertEqual(decision.decision, "restrict")
        self.assertIsNotNone(decision.policy_id)
        self.assertEqual(decision.enforcement_status, "application_recorded")

    def test_retention_is_preview_only_and_requires_admin_permission(self):
        self.devices.register_device(self.admin, {"application_id": "retention-demo"})
        preview = self.devices.retention_preview(self.admin, activity_days=30, flow_days=30,
                                                 session_days=30, decision_days=30)
        self.assertEqual(set(preview), {"device_activity", "network_flows", "monitoring_sessions", "device_policy_decisions"})
        with self.assertRaises(AuthorizationError):
            self.devices.retention_preview(self.analyst)

    def test_network_session_batched_storage_bounds_and_validation(self):
        store = NetworkMetadataStore(self.database, self.identity, queue_limit=4, batch_size=2)
        session = store.start_session(self.admin, "Synthetic Ethernet", "interface-id")
        self.assertTrue(store.enqueue_flow(flow("metadata-flow-a")))
        self.assertTrue(store.enqueue_flow(flow("metadata-flow-b", source_port=53000)))
        self.assertFalse(store.enqueue_flow(flow("invalid-ip", source_ip="not-an-ip")))
        self.assertEqual(store.dropped_flow_count, 1)
        store.stop_session(self.admin, reason="unit_test", packet_count=4, flow_count=2)
        flows = store.recent_flows(self.admin)
        self.assertEqual(len(flows), 2)
        self.assertEqual({item["monitoring_session_id"] for item in flows}, {session})
        sessions = store.recent_sessions(self.admin)
        self.assertEqual(sessions[0]["status"], "failed")
        self.assertEqual(sessions[0]["error_code"], "invalid_flow_metadata")
        self.assertEqual(sessions[0]["dropped_flow_count"], 1)
        with closing(sqlite3.connect(self.database)) as db:
            columns = {row[1] for row in db.execute("PRAGMA table_info(network_flows)")}
            self.assertFalse(any("payload" in name.casefold() for name in columns))
            self.assertEqual(db.execute("SELECT flow_count FROM monitoring_sessions WHERE monitoring_session_id=?", (session,)).fetchone()[0], 2)

    def test_network_queue_backpressure_and_expired_session_rejection(self):
        store = NetworkMetadataStore(self.database, self.identity, queue_limit=1, batch_size=1)
        store._session_id = "synthetic-session"
        self.assertTrue(store.enqueue_flow(flow("queued-flow")))
        self.assertFalse(store.enqueue_flow(flow("overflow-flow")))
        self.assertEqual(store.dropped_flow_count, 1)
        with self.assertRaises(AuthorizationError):
            self.identity.logout(self.analyst)
            self.devices.register_device(self.analyst, {"application_id": "revoked"})
        with self.assertRaises(AuthorizationError):
            self.devices.create_policy(self.analyst, "expired-policy", "default", "*", "block")

    def test_parallel_duplicate_registrations_and_writer_failure_are_observable(self):
        ids = []
        errors = []
        def add():
            try:
                ids.append(self.devices.register_device(self.admin, {"application_id": "parallel-device"}))
            except Exception as exc:  # pragma: no cover - assertion reports any unexpected worker failure
                errors.append(exc)
        threads = [threading.Thread(target=add) for _ in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(10)
        self.assertFalse(errors)
        self.assertEqual(len(set(ids)), 1)

        store = NetworkMetadataStore(self.database, self.identity, queue_limit=10, batch_size=2)
        session = store.start_session(self.admin, "Synthetic interface")
        import unittest.mock
        original = initialize_database
        with unittest.mock.patch("app.security.device_management.initialize_database", side_effect=OSError("synthetic failure")):
            store.enqueue_flow(flow("write-failure"))
            # Let the worker process the item under the injected database fault.
            store._queue.join()
        self.assertIsNotNone(store.last_error)
        store.stop_session(self.admin, reason="storage_failure", failed=True, error_code="write_failure")
        self.assertEqual(store.recent_sessions(self.admin)[0]["monitoring_session_id"], session)


if __name__ == "__main__":
    unittest.main()
