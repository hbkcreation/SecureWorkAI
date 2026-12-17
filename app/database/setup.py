"""Windows desktop first-run provisioning and explicit offline schema upgrade."""
from contextlib import closing
import argparse
import getpass
import os
from pathlib import Path
import sqlite3
import sys
import tempfile
import warnings

from app.database.manager import (
    CURRENT_SCHEMA_VERSION, DatabaseError, _maintenance_marker, _reject_reparse_components,
    _validate_db_path, connect, database_connection, initialize_database,
)
from app.database.recovery import exclusive
from app.security.auth import DEFAULT_ACCOUNT_STORE
from app.security.event_store import DEFAULT_EVENT_DB_PATH
from app.security.identity import IdentityService, AccountError, _HASHER, _stamp


def require_current(path):
    path = _validate_db_path(path, allow_missing=False)
    if _maintenance_marker(path).exists():
        raise DatabaseError("Interrupted maintenance. Follow docs/DATABASE_BACKUP_RECOVERY.md.")
    with closing(connect(path, readonly=True)) as db:
        version = db.execute("PRAGMA user_version").fetchone()[0]
        if version != CURRENT_SCHEMA_VERSION:
            raise DatabaseError("Schema mismatch. Stop and follow docs/PRODUCTION_MIGRATION_GUIDE.md.")


def provision(path, accounts, username, password):
    path = _validate_db_path(path)
    accounts = Path(accounts)
    _reject_reparse_components(accounts)
    display, key = IdentityService._validated_username(username)
    IdentityService._validate_password(password)
    if not password.strip():
        raise AccountError("Choose a non-blank password.")

    def check_empty():
        conflicts = (path, accounts, _maintenance_marker(path), path.parent / "db_backups",
                     *(Path(str(path) + suffix) for suffix in ("-wal", "-shm", "-journal")))
        if any(os.path.lexists(item) for item in conflicts):
            raise DatabaseError("Existing installation detected. Follow the migration or recovery guide.")

    with exclusive(path):
        check_empty()
        with tempfile.TemporaryDirectory(dir=path.parent, prefix=".setup-") as folder:
            staged = Path(folder) / "new.db"
            initialize_database(staged)
            with database_connection(staged) as db, db:
                when = _stamp()
                uid = IdentityService._insert_user(db, display, key, _HASHER.hash(password), when)
                IdentityService._grant_role(db, uid, "administrator", when, None)
                db.execute("UPDATE identity_state SET active_source='database',activated_at_utc=? WHERE singleton=1",
                           (when,))
                IdentityService._audit(db, when, "administrator_provisioned", None, uid)
                if db.execute("PRAGMA foreign_key_check").fetchone() or db.execute(
                        "PRAGMA integrity_check").fetchone() != ("ok",):
                    raise DatabaseError("Database validation failed.")
            check_empty()
            # Windows rename fails if the destination appeared while preparing the stage.
            if os.name == "nt":
                staged.rename(path)
            else:
                os.link(staged, path)


def upgrade(path, confirmation):
    path = _validate_db_path(path, allow_missing=False)
    if confirmation != "UPGRADE" or not path.stat().st_size:
        raise DatabaseError("Upgrade cancelled or database empty.")
    with exclusive(path):
        initialize_database(path)
        require_current(path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--upgrade", action="store_true", help="Upgrade existing schema after offline backup")
    args = parser.parse_args()
    try:
        if args.upgrade:
            upgrade(DEFAULT_EVENT_DB_PATH, input("Confirm offline backup and type UPGRADE: "))
            print("Schema checked. Authentication source unchanged.")
        else:
            user = input("Choose the first administrator username: ")
            with warnings.catch_warnings():
                warnings.simplefilter("error", getpass.GetPassWarning)
                password = getpass.getpass("New password (12 or more characters): ")
                if password != getpass.getpass("Repeat password: "):
                    raise AccountError("Passwords differ.")
            config = Path(getattr(sys,"securework_home",Path(__file__).resolve().parents[2])) / "config"
            _reject_reparse_components(config)
            config.mkdir(exist_ok=True)
            provision(DEFAULT_EVENT_DB_PATH, DEFAULT_ACCOUNT_STORE, user, password)
            print("Database initialized. Administrator created. Run python -m app.main.")
        return 0
    except (AccountError, DatabaseError) as exc:
        print(f"Setup stopped. {exc}")
    except (OSError, sqlite3.Error, EOFError, getpass.GetPassWarning, KeyboardInterrupt) as exc:
        print(f"Setup stopped ({type(exc).__name__}). Use a private interactive terminal and check file access.")
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
