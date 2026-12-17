# D60-B2.1 Authentication Hardening and Test Isolation Report

Date: 2026-12-15

## Summary

D60-B2.1 closes a regression path where GUI tests could construct services with default project data paths. Tests now use disposable data, credentials, configuration, IDS model, and synthetic model paths; production path access raises `ProtectedTestPathError`. Database path validation applies the same guard at the central SQLite boundary, so direct database-manager construction cannot bypass the test fixture.

## Test isolation

- `tests/test_000_isolation_bootstrap.py` creates a unique temporary root, sets environment overrides before later test modules import app services, removes SMTP credentials from the test process, and safely removes only its own temporary directory at process exit.
- The guard checks `data`, `config`, and `models` paths under the project and accepts temp paths. It applies in unittest/pytest processes and in explicitly marked test subprocesses; child processes inherit the test environment.
- Event store, identity service, account store, app config loaders/savers, proxy backup, IDS models, and synthetic model paths validate their paths.
- Dashboard GUI tests inject temporary paths and fake USB/network providers. The test fixture waits for global Qt workers to finish before deleting its temp directory.
- A regression test proves production database paths fail closed.

## Authentication source behavior

Authentication continues to follow the explicit `identity_state.active_source` value. Legacy credentials remain authoritative until explicit migration. When SQLite is selected, an unavailable or failing SQLite login fails closed and never falls back to the legacy file. Legacy account authentication does not grant a manufactured database identity or administrator role. No real credentials or database were migrated.

Legacy mode remains a transition limitation: the legacy file has no durable RBAC identity or audit trail. A legacy-authenticated user may view the dashboard, while protected dashboard actions require a database-backed session. Move to SQLite credentials only through the documented, explicit, recoverable migration after operational approval.

## RBAC and session lifecycle

The database service facade checks permissions at the operation boundary for event search, health, backup, retention preview/apply, and offline restore. Denied permission checks record `authorization_denied` with actor id and permission only. Missing or malformed session inputs fail closed.

Session validation revokes and audits inactivity and maximum-lifetime expiry. Security-sensitive account, role, password, reset, and lockout changes revoke outstanding sessions and record counts and reason codes. Existing controls continue to protect the last active administrator and prevent self-role escalation. Tests cover unauthorized user/role changes, backup/retention access, expired/revoked sessions, account and role lifecycle, password change, maximum lifetime, and audit secret exclusion.

## Audit coverage

Successful and failed/locked database authentication, logout, reauthentication, user/status/password/role changes, session expiration/revocation, and denied permissions are audited. Credential migration success is audited in its activation transaction; a failed transaction attempts a separate minimal failure audit containing only the exception type. Audit data does not include password values, password hashes, raw session tokens, or exception messages.

## Verification

- `.venv\Scripts\python.exe -m pip check`: passed; no broken requirements.
- `.venv\Scripts\python.exe -m unittest discover -s tests -v`: 271 tests, zero failures/errors, one existing Windows symlink-creation skip.
- `.venv\Scripts\python.exe -W always::ResourceWarning -m unittest discover -s tests -v`: 271 tests, zero failures/errors, one existing Windows symlink-creation skip. No `ResourceWarning` was emitted.
- `git diff --check`: passed. Git emitted line-ending conversion notices for existing working-tree files; no whitespace errors were reported.
- Production database checksum and legacy credential-file checksum matched their pre-test baselines. Checksums were compared internally; file contents and checksum values were not printed.
- Existing verified recovery snapshot `data/db_backups/events-f92be5fa104440adb5a487c5b646bd4c.sqlite` remains present. No recovery backup was removed.

## D60-B2.1 changes

Application path guards and explicit test path injection were added across database manager, account/event/identity stores, configuration services, model services, dashboard construction, and the application entry point. Regression fixture updates cover GUI isolation and identity authorization/audit behavior. No user-management GUI was implemented. Argon2id remains in place; the live IDS compatibility gate, selected-storage export restrictions, and payload-free flow handling were not changed by this work.

## Remaining limitations and D60-C readiness

Legacy mode is intentionally not upgraded to SQLite authentication in this task; it has no database-backed authorization or durable audit identity. SQLite RBAC and lifecycle controls are ready for the next phase after an explicitly authorized migration plan, recovery validation, and deployment-specific review. The real database remains at its existing schema version and the production credentials remain in their original source. No commit or push was made.
