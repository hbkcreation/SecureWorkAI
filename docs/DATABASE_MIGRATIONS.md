# Desktop SQLite Migrations

## Version source and ledger

`PRAGMA user_version` is the single authoritative current version. The `db_migration_history` table is an applied-migration ledger containing version, stable name, UTC application time, and checksum. Initialization checks that the ledger agrees with `user_version`; it refuses mismatches, unknown versions, and future versions. The old `db_schema_migrations(version)` table is recognized only as a compatibility marker written by the earlier manager. It is left intact and is not used as current-version truth.

Version 1 (`desktop_database_foundation`) preserves or creates the event table and timestamp index, creates the migration ledger and administrative audit table, upgrades the legacy audit table with nullable `details` when needed, and writes `user_version=1`. There is no credential migration and no event row transformation.

Version 2 (`identity_rbac_sessions`) adds the user, role, permission, grant, authentication-history, session, and authentication-source tables. It seeds the fixed role and permission catalog only: no users or administrator credentials are created. Existing security event rows and IDs are unchanged. The identity migration runs transactionally after the protected verified pre-migration backup.

Version 3 (`device_network_metadata`) adds device inventory and hashed identifier references, application-recorded device policies and decisions, device activity, monitoring sessions, and payload-free network flow summaries. It adds `devices.register` and `devices.status.manage` permissions and the administrator/analyst grants. A default unknown-device `restrict` policy is seeded. Existing rows in `security_events` and all identity tables are preserved. Fresh database initialization applies versions 1, 2, and 3 in order; an existing v2 database takes a verified protected pre-migration snapshot before v3 DDL.

Version 4 (`security_events_alerts_audit`) extends the existing event table with unique event UID, category/source/rule/method provenance and optional device/session/flow links, backfills legacy UIDs without changing event IDs, and adds intrusion alerts, status history, assignments, investigation notes, notification history, and structured audit records. It adds alert-action permissions to administrators and security analysts and notification-settings management to administrators. Indexes cover event category/severity and alert/audit history queries. Existing event and identity rows are preserved; the whole v4 migration runs in the verified pre-migration transaction.

## Initialization flow

1. Validate the database path and reject a linked/reparse database path, directory, or non-SQLite file.
2. Open with foreign keys, a five-second busy timeout, trusted-schema restrictions, and full synchronous writes.
3. Require DELETE rollback journal mode; WAL conversion is deliberately not implicit.
4. Start `BEGIN IMMEDIATE`, inspect version markers and migration ledger, and reject unsupported/future states.
5. For an existing database needing migration, take a verified SQLite online backup while the writer reservation prevents concurrent writes.
6. Apply the migration DDL, insert the history row and audit event, set `PRAGMA user_version`, and commit as one transaction.
7. On SQLite/migration failure, roll back. If an existing compatible audit table is available, record a migration failure containing only the exception type. The protected pre-migration backup remains available.

Fresh databases have no pre-migration backup because there is no prior data to preserve. Repeated initialization checks the same version and performs no DDL. No migration is automatically run against the inspected production database during B1 tests.

## Migration authoring rules

- Add a numbered forward-only migration and its stable checksum; never lower `user_version`.
- Keep every DDL/data change inside a transaction supported by SQLite.
- Make additions compatible with existing event readers or update those readers in the same reviewed change.
- Test both an isolated fresh fixture and a sanitized legacy fixture. Before every existing-database migration, create and verify the protected backup.
- Reject unknown future schema versions rather than attempting a downgrade or best-effort repair.
- Never put passwords, authentication hashes, SMTP secrets, or raw packet contents in migration/audit diagnostics.

## Journal and concurrency

The inspected database uses SQLite DELETE journaling and has one writer-oriented local desktop workload. WAL would add `-wal`/`-shm` sidecar lifecycle requirements to Windows restore and replacement; it is therefore not enabled. Databases already in another journal mode are reported as requiring offline maintenance. Same-process operations use one per-file reentrant lock; SQLite busy timeout handles competing external writers. This is not a distributed lock protocol.

## Legacy database status

The checked-in workspace database's original state was `user_version=0`, DELETE journal mode, 16,384 bytes, and zero security events. The version 2 migration is applied on normal store initialization after a protected pre-migration backup. If that backup or schema verification fails, no migration DDL is committed. B2 credential import remains a separate explicit operation and is not triggered by startup.

## Controlled credential transition

Credential import is never invoked from application startup or automated tests. Run `python -m app.security.migrate_accounts` only when ready to transition, and type `MIGRATE` at its explicit confirmation prompt. The operator selects one existing account as the initial administrator; all other imported accounts receive `standard_user`. The command validates the legacy document and Argon2id formats, checks case-folded uniqueness, creates and SHA-256 verifies a byte-for-byte local credential recovery copy and a protected verified SQLite backup, imports hashes unchanged, and flips `identity_state.active_source` in the same transaction. The legacy file is preserved and the recovery copy inherits its directory's Windows ACL. A repeated migration is refused safely. A failed transaction leaves the legacy source authoritative.

While `identity_state` says `legacy`, authentication consults only `accounts.json`; a read-only version/source check avoids migrating the actual database just to select a credential source. After activation, authentication consults only SQLite. Use `python -m app.security.provision_account` for provisioning: database mode requires administrator authentication and creates a standard user through the service. It refuses to write to the inactive legacy credential file.

## Version 5

The maintenance migration creates a singleton maintenance_settings row with both schedules disabled, indexed maintenance_history and indexes on alert/event and flow/event references. Schema versions 0 through 4 advance sequentially after a verified protected snapshot. The ledger must be contiguous.
