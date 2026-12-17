"""Explicit local-account provisioning command for SecureWork AI."""
from __future__ import annotations

import argparse
import getpass
from pathlib import Path

from app.security.auth import DEFAULT_ACCOUNT_STORE, AccountProvisioningError, AccountStorageError, LocalAccountStore
from app.security.event_store import DEFAULT_EVENT_DB_PATH
from app.security.identity import AccountError, AuthenticationError, AuthorizationError, IdentityService


def main() -> int:
    parser = argparse.ArgumentParser(description="Provision a local SecureWork AI account.")
    parser.add_argument("--store", type=Path, default=DEFAULT_ACCOUNT_STORE, help="Explicit local account-store path.")
    parser.add_argument("--database", type=Path, default=DEFAULT_EVENT_DB_PATH,
                        help="SQLite identity database after the controlled transition.")
    parser.add_argument("--username", help="Local username. If omitted, it is requested interactively.")
    arguments = parser.parse_args()

    identity = IdentityService(arguments.database)
    source = identity.auth_source()
    if source == "unavailable":
        print("Identity storage is unavailable. No account was changed.")
        return 1
    if source == "database":
        administrator = input("Administrator username: ").strip()
        admin_password = getpass.getpass("Administrator password: ")
        login = identity.login(administrator, admin_password)
        if not login.authenticated or login.session is None:
            print("Account creation failed: administrator authentication was not accepted.")
            return 1
        username = arguments.username or input("New username: ").strip()
        password = getpass.getpass("New account password: ")
        confirmation = getpass.getpass("Confirm password: ")
        if password != confirmation:
            identity.logout(login.session)
            print("Passwords do not match.")
            return 2
        try:
            identity.create_user(login.session, username, password)
        except (AccountError, AuthenticationError, AuthorizationError) as exc:
            print(f"Account creation failed: {exc}")
            identity.logout(login.session)
            return 1
        identity.logout(login.session)
        print("Database user created with the standard_user role.")
        return 0

    username = arguments.username or input("Username: ").strip()
    password = getpass.getpass("Password: ")
    confirmation = getpass.getpass("Confirm password: ")
    if password != confirmation:
        print("Passwords do not match.")
        return 2

    try:
        LocalAccountStore(arguments.store).provision(username, password)
    except (AccountProvisioningError, AccountStorageError) as exc:
        print(f"Account provisioning failed: {exc}")
        return 1
    print("Local account provisioned. Keep the account-store file protected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
