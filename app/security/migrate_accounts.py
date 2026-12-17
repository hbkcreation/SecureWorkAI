"""Explicit operator-driven transition from accounts.json to SQLite users."""
from __future__ import annotations

import argparse
from pathlib import Path

from app.security.auth import DEFAULT_ACCOUNT_STORE, LocalAccountStore
from app.security.event_store import DEFAULT_EVENT_DB_PATH
from app.security.identity import AccountError, migrate_legacy_accounts


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Import validated existing Argon2id account hashes into the local user database."
    )
    parser.add_argument("--store", type=Path, default=DEFAULT_ACCOUNT_STORE,
                        help="Legacy account JSON path (read-only source).")
    parser.add_argument("--database", type=Path, default=DEFAULT_EVENT_DB_PATH,
                        help="Local SQLite event and identity database path.")
    arguments = parser.parse_args()
    administrator = input("Existing account to designate as the initial administrator: ").strip()
    print("This imports existing Argon2id hashes and activates SQLite authentication.")
    if input("Type MIGRATE to continue: ").strip() != "MIGRATE":
        print("Credential migration cancelled; no accounts were changed.")
        return 2
    try:
        result = migrate_legacy_accounts(
            arguments.database,
            account_store=LocalAccountStore(arguments.store),
            administrator_username=administrator,
        )
    except (AccountError, OSError, ValueError) as exc:
        print(f"Credential migration was not activated: {exc}")
        return 1
    print(f"Imported {result['imported_accounts']} accounts. Database authentication is active.")
    print(f"Verified credential recovery copy: {result['credential_backup']}")
    print(f"Verified protected database backup: {result['database_backup']}")
    print("The legacy account file was preserved.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
