import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from app.database.manager import DatabaseError, database_connection, _apply_v1, _maintenance_marker
from app.database.setup import provision, upgrade, require_current
from app.security.identity import IdentityService, AccountError


class FirstRunTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.db = Path(directory.name) / "data" / "new.db"
        self.accounts = self.db.with_name("accounts.json")
        self.secret = secrets.token_urlsafe(24)

    def install(self):
        provision(self.db, self.accounts, "Local.Admin", self.secret)

    def test_normal_interpreter_guard_does_not_classify_itself_as_a_test(self):
        import os
        import sys
        import subprocess
        env = {k:v for k,v in os.environ.items() if not k.startswith("SECUREWORK_")}
        subprocess.run([sys.executable, "-I", "-c",
            "import sys, unittest; sys.path.insert(0,sys.argv[1]); "
            "from app.security.test_isolation import assert_safe_in_tests,in_test_process; "
            "assert_safe_in_tests(sys.argv[2]); assert not in_test_process()",
            str(Path(__file__).resolve().parents[1]), str(self.db)], env=env, check=True, timeout=20)

    def test_clean_install(self):
        self.install()
        require_current(self.db)
        i = IdentityService(self.db)
        self.assertEqual(i.auth_source(), "database")
        actor = i.login("local.admin", self.secret).session
        self.assertTrue(i.has_permission(actor, "database.maintenance"))
        self.assertTrue(i.logout(actor))
        with database_connection(self.db) as db:
            self.assertEqual(db.execute("SELECT backup_enabled,auto_cleanup FROM maintenance_settings").fetchone(),(0,0))
            self.assertTrue(db.execute("SELECT password_hash FROM users").fetchone()[0].startswith("$argon2id$"))
        original = self.db.read_bytes()
        with self.assertRaises(DatabaseError):
            self.install()
        self.assertEqual(self.db.read_bytes(), original)
        self.assertFalse(self.accounts.exists())

    def test_refuse_prior_data_and_invalid_input(self):
        with self.assertRaises(AccountError):
            provision(self.db,self.accounts,"Local.Admin","tiny")
        self.db.parent.mkdir(exist_ok=True)
        for path in (self.accounts,_maintenance_marker(self.db),Path(str(self.db)+"-wal")):
            path.write_bytes(b"fixture")
            with self.assertRaises(DatabaseError):
                self.install()
            self.assertEqual(path.read_bytes(),b"fixture")
            path.unlink()
        self.assertFalse(self.db.exists())

    def test_interruption_never_publishes(self):
        with patch.object(IdentityService,"_grant_role",side_effect=OSError):
            with self.assertRaises(OSError):
                self.install()
        self.assertFalse(self.db.exists())
        self.assertFalse(list(self.db.parent.glob(".setup-*")))

    def test_upgrade_must_be_explicit(self):
        self.db.parent.mkdir()
        with database_connection(self.db) as db, db:
            _apply_v1(db)
        original = self.db.read_bytes()
        with self.assertRaises(DatabaseError):
            require_current(self.db)
        with self.assertRaises(DatabaseError):
            upgrade(self.db,"")
        self.assertEqual(self.db.read_bytes(),original)
        upgrade(self.db,"UPGRADE")
        require_current(self.db)
        self.assertEqual(IdentityService(self.db).auth_source(),"legacy")
        self.assertTrue(list((self.db.parent/"db_backups").glob("*.sqlite")))
