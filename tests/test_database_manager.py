import tempfile
import unittest
import sqlite3
from contextlib import closing
from pathlib import Path
import json
import os
from concurrent.futures import ThreadPoolExecutor
from unittest.mock import patch
from app.database.manager import CURRENT_SCHEMA_VERSION, DatabaseManager
from app.database.manager import BackupError, DatabaseError, DatabasePathError, MigrationError, RestoreError
from app.security.event_store import SecurityEventStore
from test_event_store import make_event

class DatabaseManagerTests(unittest.TestCase):
    def test_existing_records_search_and_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp)/'events.db')
            store.save_event(make_event('one','2026-10-15T10:00:00+00:00'))
            manager = DatabaseManager(store)
            manager.initialize()
            manager.initialize()
            self.assertEqual(manager.health(), {'events':1,'integrity':'ok'})
            self.assertEqual(len(manager.search('attack')),1)
            self.assertEqual(manager.search("' OR 1=1 --"),[])
            self.assertEqual(manager.search(offset=1),[])
            backup = manager.backup()
            self.assertEqual(len(SecurityEventStore(backup).get_recent_events()),1)
            with closing(sqlite3.connect(store.database_path)) as db, db:
                self.assertEqual(db.execute("SELECT action FROM db_audit WHERE action='backup'").fetchone(),('backup',))

            # Windows refuses to remove a database while any SQLite handle is open.
            renamed = Path(tmp) / 'events-renamed.db'
            store.database_path.rename(renamed)
            renamed.unlink()
            backup.rename(backup.with_suffix('.renamed'))
            backup.with_suffix('.renamed').unlink()
    def test_bounds(self):
        with tempfile.TemporaryDirectory() as tmp:
            manager = DatabaseManager(SecurityEventStore(Path(tmp)/'events.db'))
            for limit in (0,501,True):
                with self.assertRaises(ValueError): manager.search(limit=limit)

    def test_legacy_database_is_backed_up_migrated_and_preserves_records(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.save_event(make_event("legacy", "2026-10-15T10:00:00+00:00"))
            with closing(sqlite3.connect(path)) as db:
                db.execute("PRAGMA foreign_keys=OFF")
                db.execute("DROP TRIGGER IF EXISTS trg_db_audit_to_audit_records")
                db.execute("DROP TRIGGER IF EXISTS trg_security_event_audit")
                for table in ("maintenance_settings", "maintenance_history", "alert_notifications", "alert_notes", "alert_assignments",
                              "alert_status_history", "intrusion_alerts", "audit_records",
                              "network_flows", "monitoring_sessions", "device_policy_decisions",
                              "device_identifiers", "device_activity", "device_policies", "devices"):
                    db.execute(f'DROP TABLE IF EXISTS "{table}"')
                db.execute("DROP TABLE db_migration_history")
                db.execute("DROP TABLE db_audit")
                for table in ("sessions", "authentication_history", "role_permissions", "user_roles",
                              "permissions", "roles", "users", "identity_state"):
                    db.execute(f'DROP TABLE IF EXISTS "{table}"')
                db.execute("DELETE FROM sqlite_sequence WHERE name IN ('users','sessions','authentication_history')")
                db.execute("CREATE TABLE db_schema_migrations(version INTEGER PRIMARY KEY)")
                db.execute("INSERT INTO db_schema_migrations VALUES (1)")
                db.execute("PRAGMA user_version=0")
                db.commit()

            manager = DatabaseManager(store)
            manager.initialize()
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
            self.assertEqual([event.flow_id for event in store.get_recent_events()], ["legacy"])
            backups = manager.list_backups()
            self.assertEqual(len(backups), 1)
            self.assertTrue(backups[0].protected)
            self.assertEqual(backups[0].purpose, "pre-migration")
            self.assertEqual(backups[0].schema_version, 0)
            self.assertTrue(backups[0].verified)

    def test_failed_migration_rolls_back_and_keeps_pre_migration_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.save_event(make_event("kept", "2026-10-15T10:00:00+00:00"))
            with closing(sqlite3.connect(path)) as db:
                db.execute("DROP TABLE db_migration_history")
                db.execute("DROP TABLE db_audit")
                db.execute("PRAGMA user_version=0")
                db.commit()
            manager = DatabaseManager(store)

            def fail_after_partial_ddl(db):
                db.execute("CREATE TABLE transient_migration_marker(value INTEGER)")
                raise sqlite3.OperationalError("synthetic migration failure")

            with patch("app.database.manager._apply_v1", side_effect=fail_after_partial_ddl):
                with self.assertRaises(MigrationError):
                    manager.initialize()

            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)
                self.assertEqual(db.execute("SELECT flow_id FROM security_events").fetchone()[0], "kept")
                self.assertNotIn("transient_migration_marker", {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='table'")})
            self.assertEqual(len(manager.list_backups()), 1)

    def test_unknown_future_version_is_rejected_without_schema_changes(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            with closing(sqlite3.connect(path)) as db:
                db.execute("CREATE TABLE preserved(value TEXT)")
                db.execute("PRAGMA user_version=99")
                db.commit()
            manager = DatabaseManager(SecurityEventStore(path))
            with self.assertRaises(MigrationError):
                manager.initialize()
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 99)
                self.assertEqual(db.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall(), [("preserved",)])

    def test_central_connection_enables_foreign_keys_and_busy_timeout(self):
        from app.database.manager import database_connection
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            SecurityEventStore(path).initialize()
            with database_connection(path) as db:
                self.assertEqual(db.execute("PRAGMA foreign_keys").fetchone()[0], 1)
                self.assertEqual(db.execute("PRAGMA busy_timeout").fetchone()[0], 5000)

    def test_event_search_remains_parameterized(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            store.save_event(make_event("safe", "2026-10-15T10:00:00+00:00"))
            manager = DatabaseManager(store)
            self.assertEqual(manager.search("' OR 1=1 --"), [])

    def test_transaction_failure_rolls_back_and_releases_connection(self):
        from app.database.manager import database_connection
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.initialize()
            with self.assertRaisesRegex(RuntimeError, "abort"):
                with database_connection(path) as db:
                    with db:
                        db.execute("INSERT INTO db_audit(timestamp,action,affected) VALUES ('now','rollback',0)")
                        raise RuntimeError("abort")
            with database_connection(path) as db:
                self.assertEqual(db.execute("SELECT count(*) FROM db_audit WHERE action='rollback'").fetchone()[0], 0)
            renamed = path.with_name("released.db")
            path.rename(renamed)

    def test_concurrent_event_writes_are_serialized(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            events = [make_event(f"thread-{i}", f"2026-10-15T10:{i % 60:02d}:00+00:00") for i in range(24)]
            with ThreadPoolExecutor(max_workers=8) as pool:
                ids = list(pool.map(store.save_event, events))
            self.assertEqual(len(set(ids)), 24)
            self.assertEqual(len(store.get_recent_events(limit=100)), 24)

    def test_non_default_journal_mode_is_not_migrated_implicitly(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            with closing(sqlite3.connect(path)) as db:
                self.assertEqual(db.execute("PRAGMA journal_mode=WAL").fetchone()[0], "wal")
            with self.assertRaises(MigrationError):
                DatabaseManager(SecurityEventStore(path)).initialize()

    def test_incompatible_backup_schema_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            store.initialize()
            manager = DatabaseManager(store)
            backup = manager.backup()
            with closing(sqlite3.connect(backup)) as db:
                db.execute("DROP TABLE security_events")
                db.commit()
            metadata_path = backup.with_suffix(".json")
            metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
            metadata["size_bytes"] = backup.stat().st_size
            import hashlib
            metadata["sha256"] = hashlib.sha256(backup.read_bytes()).hexdigest()
            metadata_path.write_text(json.dumps(metadata), encoding="utf-8")
            with self.assertRaises(BackupError):
                manager.verify_backup(backup)

    def test_backup_metadata_checksum_and_health_details(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            store.save_event(make_event("backup", "2026-10-15T10:00:00+00:00"))
            manager = DatabaseManager(store)
            backup = manager.backup()
            info = manager.verify_backup(backup)
            self.assertTrue(info.verified)
            self.assertEqual(info.schema_version, CURRENT_SCHEMA_VERSION)
            self.assertGreater(info.size_bytes, 0)
            self.assertEqual(len(info.sha256), 64)
            health = manager.health_details()
            self.assertEqual(health["record_counts"]["security_events"], 1)
            self.assertEqual(health["schema_version"], CURRENT_SCHEMA_VERSION)

    def test_checksum_mismatch_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            store.save_event(make_event("backup", "2026-10-15T10:00:00+00:00"))
            manager = DatabaseManager(store)
            backup = manager.backup()
            with backup.open("r+b") as stream:
                stream.seek(-1, os.SEEK_END)
                byte = stream.read(1)
                stream.seek(-1, os.SEEK_END)
                stream.write(bytes([byte[0] ^ 1]))
            with self.assertRaises(BackupError):
                manager.verify_backup(backup)

    def test_invalid_backup_path_and_missing_maintenance_are_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            manager = DatabaseManager(SecurityEventStore(path))
            manager.initialize()
            outside = Path(tmp) / "outside.sqlite"
            with closing(sqlite3.connect(outside)) as db:
                db.execute("CREATE TABLE x(value INTEGER)")
            with self.assertRaises(DatabasePathError):
                manager.verify_backup(outside)
            with self.assertRaises(RestoreError):
                manager.restore_backup(outside)

    def test_existing_maintenance_marker_blocks_initialization_and_is_preserved(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.initialize()
            marker = path.with_name(f".{path.name}.maintenance")
            marker.write_text("offline", encoding="ascii")
            with self.assertRaises(DatabaseError):
                store.initialize()
            manager = DatabaseManager(store)
            with self.assertRaises(RestoreError):
                manager.restore_backup(Path(tmp) / "missing.sqlite", maintenance=True)
            self.assertTrue(marker.is_file())
            marker.unlink()

    def test_restore_requires_offline_maintenance_and_restores_snapshot(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.save_event(make_event("before", "2026-10-15T10:00:00+00:00"))
            manager = DatabaseManager(store)
            backup = manager.backup()
            with self.assertRaises(RestoreError):
                manager.restore_backup(backup)
            store.save_event(make_event("after", "2026-10-15T11:00:00+00:00"))
            manager.restore_backup(backup, maintenance=True)
            self.assertEqual([event.flow_id for event in store.get_recent_events()], ["before"])
            self.assertFalse(path.with_name(f".{path.name}.maintenance").exists())
            self.assertGreaterEqual(manager.health()["events"], 1)
            self.assertTrue(any(item.purpose == "pre-restore" and item.protected for item in manager.list_backups()))

    def test_failed_restore_preserves_current_database(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "events.db"
            store = SecurityEventStore(path)
            store.save_event(make_event("current", "2026-10-15T10:00:00+00:00"))
            manager = DatabaseManager(store)
            backup = manager.backup()
            backup.write_bytes(b"corrupt SQLite data")
            with self.assertRaises(BackupError):
                manager.restore_backup(backup, maintenance=True)
            self.assertEqual([event.flow_id for event in store.get_recent_events()], ["current"])
            with closing(sqlite3.connect(path)) as db:
                actions = {row[0] for row in db.execute("SELECT action FROM db_audit")}
            self.assertIn("restore_attempt", actions)
            self.assertIn("restore_outcome", actions)

    def test_retention_is_preview_only_and_keeps_protected_and_recovery_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = SecurityEventStore(Path(tmp) / "events.db")
            store.initialize()
            manager = DatabaseManager(store)
            protected = manager.backup(purpose="pre-migration", protected=True)
            ordinary_one = manager.backup()
            ordinary_two = manager.backup()
            preview = manager.retention_preview(max_age_days=1, max_backups=1, minimum_verified=1)
            self.assertIn(protected, [item.path for item in preview.retained])
            self.assertIn(ordinary_one, [item.path for item in preview.eligible] + [item.path for item in preview.retained])
            with self.assertRaises(DatabaseError):
                manager.apply_retention(preview)
            deleted = manager.apply_retention(preview, confirm=True)
            self.assertEqual(set(deleted), {ordinary_one})
            remaining = manager.list_backups()
            self.assertIn(protected, [item.path for item in remaining])
            self.assertIn(ordinary_two, [item.path for item in remaining])
