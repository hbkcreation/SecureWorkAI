# D60-B2 Implementation Report

## Scope and inspection

The desktop app previously authenticated exclusively against `data/accounts.json`, which contains Argon2 encoded password hashes. `LocalAccountStore` validates the JSON shape and verifies hashes, but there was no username normalization, account lifecycle, RBAC, durable authentication history, lockout, or revocable server-side session. `LoginWindow` invoked a boolean authentication function and passed no user/session identity to the dashboard. No registration or password recovery flow exists. The PostgreSQL schema is separate from the desktop SQLite database.

The checked-in SQLite event database began this work at schema version 0 with the original event table, DELETE journal mode, 16,384 bytes, and zero events. Real account data was not imported. Synthetic Argon2id account stores and temporary SQLite databases were used for identity migration tests.

## Implementation

- Extended the forward-only D60-B1 database manager to schema version 2. The transactional v2 migration creates users, roles, permissions, grants, authentication history, revocable sessions, and one-row credential-source state. It seeds only role and permission definitions, preserving all security events and creating no user or administrator.
- Added `IdentityService` for normalized user creation/lookups/listing, activation/deactivation/lock status, Argon2id password change/reset, role grants/removal, deny-by-default permission checks, failed-login history, temporary lockout, successful-login tracking, reauthentication, session creation/activity/expiry/revocation, and audit records. Ordinary `UserView` results never contain hashes.
- Added `AuthorizedDatabaseService`; the database panel uses it for event browsing, health, and backups under a live session. Retention preview/application and offline restore are permission checked in the service façade. Restore remains absent from the normal GUI and retains the D60-B1 explicit maintenance requirement.
- Integrated login source routing into `LoginWindow`. A read-only schema/source check selects either legacy JSON or SQLite; the application never authenticates against both. Legacy remains the source until explicit migration activation. Database-authenticated sessions are revoked at logout, on idle/maximum expiration, deactivation, lockout, password change, or permission change. Dashboard operations and navigation have service checks; app input refreshes activity and a timer enforces expiry/revocation.
- Added explicit `python -m app.security.migrate_accounts` for controlled credential transition. It requires the operator to choose an existing account for initial administrator and type `MIGRATE`, validates only Argon2id hashes, rejects case-fold collisions, makes and verifies a same-directory credential recovery copy and protected database backup, imports hashes unchanged, verifies the imported set, and activates the database source transactionally. It does not read plaintext passwords or delete/replace the original JSON. Repeat migration is refused.
- Updated `python -m app.security.provision_account` to create database users only after administrator authentication once database auth is active; those accounts receive `standard_user`. Legacy provisioning remains available only while the legacy source is authoritative.
- Added `docs/DATABASE_AUTHENTICATION_RBAC.md` with the complete matrix, transition steps, session behavior, and local-OS-administrator limits. Updated `docs/DATABASE_SCHEMA.md` and `docs/DATABASE_MIGRATIONS.md` with actual v2 tables and transition safety.

## Role matrix

The implemented matrix is documented in `DATABASE_AUTHENTICATION_RBAC.md`. Administrator has all listed permissions; security analyst can work with events, alerts, network monitoring/IDS, and database health; standard user can view the dashboard and manage their approved workspace; auditor has read-only event, alert, device, network, audit, and database-health access. All unspecified permissions are denied.

User/role mutation requires an active administrator session and recent reauthentication. User creation always grants `standard_user`; only the explicitly designated existing legacy account receives the initial administrator role. Self-role changes are refused. The final active administrator cannot be deactivated or lose the administrator role. Security changes revoke target sessions and increment the session version.

## Verification

- `test_identity.py`: 10 isolated tests passed, including explicit migration/hash preservation, malformed/colliding fixture handling, rollback, legacy-source no-migration check, RBAC, admin protections, lockout, reauthentication/password changes, authorized database operations, and session expiry.
- `test_database_manager.py`: 18 tests passed, including migration/backup/restore/retention and legacy version-0 event preservation under schema v2.
- Full regression command: `python -W always::ResourceWarning -m unittest discover -s tests -v`, with `SECUREWORK_EVENT_DB_PATH` set to a unique temporary directory and cleaned after the run.
- Full result: **266 tests run, 265 passed, 0 failures, 0 errors, 1 existing platform-dependent skip**. No `ResourceWarning` was emitted.
- Python compilation succeeded for the changed application and test modules. `pip check` reported no broken requirements.

## Real-database recovery note

One initial focused GUI test invocation was not isolated and triggered the app's normal schema initialization on the real event database. The protected D60 pre-migration snapshot was verified against its manifest, SHA-256, SQLite integrity, and version 0, then used to restore the database. A read-only final check confirmed the original 16,384-byte size, original modification timestamp, `user_version=0`, DELETE journal mode, original tables, and zero events. The verified protected snapshot remains under `data/db_backups` as a recovery copy. The GUI test now injects both a temporary database and a synthetic account store, and the final full suite used only a temporary database.

## Boundaries and remaining work

- The actual legacy credential file was not migrated. Operators must review the chosen initial administrator before running the explicit migration command.
- There is no user-management GUI. The service APIs enforce account and role mutations; the provisioning CLI supports creating standard users after administrator authentication.
- Application RBAC cannot defend against a local Windows administrator who controls the process or SQLite files. Local audit rows are not tamper proof. Database restore stays an offline maintenance operation, not a regular user GUI feature.
- No credentials, password hashes, registration defaults, or administrator passwords were added to docs/logs. No changes were made to the Argon2id library dependency, selected-storage export, event payload policy, or IDS feature gate.
- No commit or push was made. Pre-existing user Git changes and unrelated files were preserved.
