"""Synthetic database identity, migration, RBAC and session tests."""
from __future__ import annotations

from contextlib import closing
import json
from pathlib import Path
import sqlite3
import tempfile
import unittest

from app.database.manager import CURRENT_SCHEMA_VERSION, initialize_database
from app.security.auth import LocalAccountStore
from app.security.identity import (
    AccountError, AuthorizationError, IdentityService, authenticate_compatible,
    AuthorizedDatabaseService, migrate_legacy_accounts,
)


class IdentityServiceTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.root = Path(self.temp.name)
        self.database = self.root / "identity.db"
        self.service = IdentityService(self.database)
        self.service.initialize()

    def tearDown(self):
        self.temp.cleanup()

    def _migrate(self):
        legacy = LocalAccountStore(self.root / "accounts.json")
        legacy.provision("Admin.User", "Synthetic-admin-password-123!")
        legacy.provision("Analyst", "Synthetic-analyst-password-456!")
        result = migrate_legacy_accounts(
            self.database, account_store=legacy, administrator_username="admin.user",
        )
        self.assertEqual(result["imported_accounts"], 2)
        self.assertTrue(result["credential_backup"].exists())
        self.assertTrue(result["database_backup"].exists())
        return legacy

    def test_schema_v2_and_role_matrix_are_seeded_without_accounts(self):
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], CURRENT_SCHEMA_VERSION)
            self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 0)
            self.assertEqual(db.execute("SELECT active_source FROM identity_state").fetchone()[0], "legacy")
            roles = {row[0] for row in db.execute("SELECT role_key FROM roles")}
            self.assertEqual(roles, {"administrator", "security_analyst", "standard_user", "auditor"})

    def test_explicit_credential_migration_preserves_argon_hashes_and_activates_once(self):
        legacy = self._migrate()
        original = legacy.path.read_bytes()
        backup = legacy.path.with_name(legacy.path.name + ".pre-d60b2.bak")
        self.assertEqual(original, backup.read_bytes())
        self.assertEqual(original, legacy.path.read_bytes())
        self.assertEqual(self.service.auth_source(), "database")
        self.assertTrue(authenticate_compatible("ADMIN.USER", "Synthetic-admin-password-123!",
                                                database_path=self.database, account_store=legacy).authenticated)
        self.assertFalse(authenticate_compatible("Analyst", "wrong-password-000",
                                                 database_path=self.database, account_store=legacy).authenticated)
        with self.assertRaises(AccountError):
            migrate_legacy_accounts(self.database, account_store=legacy, administrator_username="Admin.User")
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 2)
            stored = db.execute("SELECT password_hash FROM users WHERE normalized_username='admin.user'").fetchone()[0]
            self.assertTrue(stored.startswith("$argon2id$"))

    def test_duplicate_normalized_legacy_names_abort_before_activation(self):
        legacy = LocalAccountStore(self.root / "accounts.json")
        legacy.provision("Alice", "Synthetic-password-alpha-001!")
        # Produce a valid second legacy entry whose key collides after casefold.
        document = json.loads(legacy.path.read_text(encoding="utf-8"))
        document["accounts"]["alice"] = document["accounts"]["Alice"]
        legacy.path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(AccountError):
            migrate_legacy_accounts(self.database, account_store=legacy, administrator_username="Alice")
        self.assertEqual(self.service.auth_source(), "legacy")
        self.assertFalse(legacy.path.with_name(legacy.path.name + ".pre-d60b2.bak").exists())

    def test_role_authorization_user_management_and_sensitive_fields_excluded(self):
        self._migrate()
        admin = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        analyst = self.service.login("analyst", "Synthetic-analyst-password-456!").session
        self.assertIsNotNone(admin)
        self.assertIsNotNone(analyst)
        self.assertTrue(self.service.has_permission(admin, "users.manage"))
        self.assertFalse(self.service.has_permission(analyst, "users.manage"))
        with self.assertRaises(AuthorizationError):
            self.service.create_user(analyst, "NewUser", "Synthetic-new-password-999!")
        created = self.service.create_user(admin, "NewUser", "Synthetic-new-password-999!")
        self.assertEqual(created.roles, ("standard_user",))
        self.assertFalse(hasattr(created, "password_hash"))
        with self.assertRaises(AuthorizationError):
            self.service.assign_role(analyst, created.user_id, "administrator")
        self.service.assign_role(admin, created.user_id, "security_analyst")
        self.assertIn("security_analyst", self.service.lookup_user(admin, "newuser").roles)
        with self.assertRaises(AuthorizationError):
            self.service.assign_role(admin, admin.user_id, "auditor")

    def test_role_changes_take_effect_for_existing_sessions_and_last_admin_is_protected(self):
        self._migrate()
        admin = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        analyst = self.service.login("analyst", "Synthetic-analyst-password-456!").session
        self.service.assign_role(admin, analyst.user_id, "auditor")
        self.assertFalse(self.service.has_permission(analyst, "users.manage"))
        refreshed_analyst = self.service.login("analyst", "Synthetic-analyst-password-456!").session
        self.assertTrue(self.service.has_permission(refreshed_analyst, "events.view"))
        with self.assertRaises(AccountError):
            self.service.set_account_status(admin, admin.user_id, "inactive")
        second_admin = self.service.create_user(admin, "SecondAdmin", "Synthetic-second-password-789!")
        self.service.assign_role(admin, second_admin.user_id, "administrator")
        admin2 = self.service.login("secondadmin", "Synthetic-second-password-789!").session
        self.service.remove_role(admin, admin2.user_id, "administrator")
        self.assertFalse(self.service.has_permission(admin2, "users.manage"))

    def test_password_change_revokes_sessions_and_reauthenticates(self):
        self._migrate()
        session = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        self.service.change_password(session, "Synthetic-admin-password-123!", "Synthetic-admin-password-new!")
        self.assertFalse(self.service.has_permission(session, "users.manage"))
        self.assertFalse(self.service.login("admin.user", "Synthetic-admin-password-123!").authenticated)
        self.assertTrue(self.service.login("admin.user", "Synthetic-admin-password-new!").authenticated)

    def test_failed_login_temporary_lockout_and_inactive_denial(self):
        self._migrate()
        service = IdentityService(self.database, max_failed_attempts=2)
        service.login("admin.user", "bad-password-000")
        result = service.login("admin.user", "bad-password-001")
        self.assertFalse(result.authenticated)
        self.assertFalse(service.login("admin.user", "Synthetic-admin-password-123!").authenticated)
        with closing(sqlite3.connect(self.database)) as db:
            actions = {row[0] for row in db.execute("SELECT outcome FROM authentication_history")}
        self.assertIn("locked", actions)
        self.assertTrue(service.cleanup_sessions() >= 0)

    def test_failed_identity_migration_rolls_back_and_keeps_legacy_authoritative(self):
        legacy = LocalAccountStore(self.root / "accounts.json")
        legacy.provision("Solo", "Synthetic-password-solo-123!")
        # Fail the audit commit after account rows are prepared.
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("CREATE TRIGGER reject_credential_audit BEFORE INSERT ON db_audit "
                       "WHEN NEW.action='credential_migration' BEGIN SELECT RAISE(ABORT,'blocked'); END")
            db.commit()
        with self.assertRaises(sqlite3.IntegrityError):
            migrate_legacy_accounts(self.database, account_store=legacy, administrator_username="Solo")
        self.assertEqual(self.service.auth_source(), "legacy")
        self.assertTrue(legacy.authenticate("Solo", "Synthetic-password-solo-123!"))
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM users").fetchone()[0], 0)
            failure = db.execute("SELECT details FROM db_audit WHERE action='credential_migration_failure'").fetchone()
            self.assertIsNotNone(failure)
            self.assertNotIn("Synthetic-password-solo-123!", failure[0])

    def test_legacy_auth_source_check_does_not_migrate_a_version_zero_database(self):
        path = self.root / "old-events.db"
        with closing(sqlite3.connect(path)) as db:
            db.execute("CREATE TABLE security_events(id INTEGER PRIMARY KEY AUTOINCREMENT, timestamp TEXT NOT NULL, "
                       "severity TEXT NOT NULL, prediction TEXT NOT NULL, attack_probability REAL, source_ip TEXT NOT NULL, "
                       "destination_ip TEXT NOT NULL, source_port INTEGER, destination_port INTEGER, protocol TEXT NOT NULL, "
                       "flow_duration REAL NOT NULL, packet_count INTEGER NOT NULL, byte_count INTEGER NOT NULL, "
                       "flow_id TEXT NOT NULL, message TEXT NOT NULL)")
        legacy = LocalAccountStore(self.root / "legacy.json")
        legacy.provision("LegacyUser", "Synthetic-password-legacy-321!")
        result = authenticate_compatible("LegacyUser", "Synthetic-password-legacy-321!",
                                         database_path=path, account_store=legacy)
        self.assertTrue(result.authenticated)
        self.assertIsNone(result.session)
        with closing(sqlite3.connect(path)) as db:
            self.assertEqual(db.execute("PRAGMA user_version").fetchone()[0], 0)

    def test_session_expiration_and_authorized_database_facade(self):
        legacy = self._migrate()
        admin = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        analyst = self.service.login("analyst", "Synthetic-analyst-password-456!").session
        store = type("Store", (), {"database_path": self.database, "initialize": self.service.initialize})()
        facade = AuthorizedDatabaseService(self.service, store)
        with self.assertRaises(AuthorizationError):
            facade.search_events(analyst)
        with self.assertRaises(AuthorizationError):
            facade.health(analyst)
        with self.assertRaises(AuthorizationError):
            facade.create_backup(analyst)
        self.assertIsInstance(facade.health(admin), dict)
        self.assertEqual(facade.search_events(admin), [])
        backup = facade.create_backup(admin)
        self.assertTrue(backup.exists())
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE sessions SET last_activity_at_utc='2000-01-01T00:00:00+00:00' "
                       "WHERE token_hash=(SELECT token_hash FROM sessions ORDER BY session_id DESC LIMIT 1)")
            db.commit()
        self.assertFalse(self.service.session_is_valid(analyst))
        self.assertFalse(self.service.has_permission(analyst, "events.view"))

    def test_denied_operations_and_expiration_are_audited_without_secrets(self):
        self._migrate()
        admin = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        analyst = self.service.login("analyst", "Synthetic-analyst-password-456!").session
        with self.assertRaises(AuthorizationError):
            self.service.require_permission(analyst, "users.manage")
        import hashlib
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE sessions SET created_at_utc='2000-01-01T00:00:00+00:00',"
                       "last_activity_at_utc='2000-01-01T00:00:00+00:00',"
                       "expires_at_utc='2000-01-01T00:01:00+00:00' WHERE token_hash=?",
                       (hashlib.sha256(admin.token.encode()).hexdigest(),))
            db.commit()
        self.assertFalse(self.service.has_permission(admin, "users.manage"))
        with closing(sqlite3.connect(self.database)) as db:
            rows = list(db.execute("SELECT action,details FROM db_audit WHERE action IN "
                                   "('authorization_denied','session_expiration')"))
        self.assertIn("authorization_denied", {row[0] for row in rows})
        self.assertIn("session_expiration", {row[0] for row in rows})
        audit_text = " ".join(row[1] for row in rows)
        self.assertNotIn(admin.token, audit_text)
        self.assertNotIn(analyst.token, audit_text)
        self.assertNotIn("Synthetic-admin-password-123!", audit_text)

    def test_invalid_session_argument_denies_cleanly(self):
        self._migrate()
        self.assertFalse(self.service.has_permission(None, "users.manage"))
        with self.assertRaises(AuthorizationError):
            self.service.require_permission(None, "users.manage")
        store = type("Store", (), {"database_path": self.database, "initialize": self.service.initialize})()
        facade = AuthorizedDatabaseService(self.service, store)
        with self.assertRaises(AuthorizationError):
            facade.health(None)

    def test_polling_does_not_refresh_idle_time_or_lose_audit_target(self):
        self._migrate()
        admin = self.service.login("admin.user", "Synthetic-admin-password-123!").session
        with closing(sqlite3.connect(self.database)) as db:
            query = "SELECT last_activity_at_utc FROM sessions WHERE user_id=?"
            db.execute("UPDATE sessions SET last_activity_at_utc=datetime('now','-1 minute') || '+00:00'")
            db.commit()
            previous = db.execute(query, (admin.user_id,)).fetchone()
            self.service.require_permission(admin, "dashboard.view")
            self.assertEqual(previous, db.execute(query, (admin.user_id,)).fetchone())
            self.assertTrue(self.service.has_permission(admin, "dashboard.view", touch=True))
            self.assertNotEqual(previous, db.execute(query, (admin.user_id,)).fetchone())
            self.service._audit(db, previous[0], "role_grant", admin.user_id, 42)
            self.assertEqual((admin.user_id, "42"), db.execute(
                "SELECT actor_user_id,object_id FROM audit_records WHERE action='role_grant' ORDER BY rowid DESC").fetchone())

    def test_maximum_session_lifetime_expires_even_when_recently_active(self):
        self._migrate()
        from datetime import timedelta
        import hashlib
        short = IdentityService(self.database, maximum_lifetime=timedelta(seconds=5))
        session = short.login("admin.user", "Synthetic-admin-password-123!").session
        with closing(sqlite3.connect(self.database)) as db:
            db.execute("UPDATE sessions SET created_at_utc='2000-01-01T00:00:00+00:00',"
                       "last_activity_at_utc=datetime('now') || '+00:00' WHERE token_hash=?",
                       (hashlib.sha256(session.token.encode()).hexdigest(),))
            db.commit()
        self.assertFalse(short.has_permission(session, "users.manage"))
        with closing(sqlite3.connect(self.database)) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM db_audit WHERE action='session_expiration'").fetchone()[0], 1)


if __name__ == "__main__":
    unittest.main()
