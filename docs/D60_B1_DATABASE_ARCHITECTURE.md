# D60-B1 Database Architecture

## Status

Implemented and tested: a centralized SQLite connection path, schema version 1 foundation migration, migration ledger, audit table, local verified backup files with JSON manifests, backup listing/verification, offline restore, retention preview, explicit retention execution, and detailed health diagnostics. The dashboard's existing `health()` response and backup API are preserved. Restore and retention deletion are not exposed in the GUI.

Proposed only: user/device/session administration, login history, policies, monitoring sessions, flow records, alert entities, ML model registry, application settings, and configurable retention policy storage. Those schemas are described in [DATABASE_SCHEMA.md](DATABASE_SCHEMA.md); this milestone creates no unused domain tables.

## Current topology

```mermaid
flowchart LR
    UI[PySide6 dashboard] --> IDS[IDSService]
    IDS --> ES[SecurityEventStore]
    ES --> DM[DatabaseManager connection and migration layer]
    DM --> DB[(data/security_events.db)]
    DM --> BA[(data/db_backups<br/>SQLite snapshot plus JSON manifest)]
    AUTH[LocalAccountStore<br/>accounts.json with Argon2id hashes] -. separate store .-> UI
    SERVER[Separate server platform<br/>PostgreSQL and backend services] -. not connected to desktop DB .-> DB
```

The desktop application has one SQLite database at `data/security_events.db`. The local authentication implementation remains in `data/accounts.json`; credentials are not migrated into SQLite. The PostgreSQL schema in `db/schema.sql` belongs to the separate server-side platform and is not used by `app/database`.

Read-only inspection of the existing desktop database found `security_events` and `idx_security_events_timestamp`, `PRAGMA user_version=0`, DELETE journal mode, no foreign-key relationships, and zero event rows. Its schema is the pre-migration event-store schema. The database was not changed during this milestone. On the next ordinary app access, the migration layer will publish and verify a protected pre-migration backup before applying version 1.

## Connection and concurrency decisions

- `connect()` is the central SQLite connection factory for application database operations. It enables foreign keys, a 5 second busy timeout, trusted-schema restrictions, and `synchronous=FULL` on writable connections.
- `database_connection()` serializes same-process access per normalized database path and always closes the connection. `SecurityEventStore` and `DatabaseManager` use it for queries and writes. Existing `with connection:` blocks still supply commit/rollback behavior; closure is provided separately.
- SQLite itself arbitrates access from other processes using the 5 second busy timeout. The application does not claim distributed locking.
- WAL is not enabled. The inspected database uses SQLite's DELETE rollback journal, matching the existing short-lived connections and Windows replacement workflow. WAL would require sidecar-aware maintenance and a quiescent conversion. The migration layer refuses a non-DELETE database instead of silently switching it.
- Migration uses `BEGIN IMMEDIATE` so another writer cannot change the database while its pre-migration snapshot is made. The backup uses a second reader connection through SQLite's online backup API. DDL and migration metadata then commit together.
- SQL values are parameterized; table names in introspection come only from internal fixed table names.

## Backup and recovery boundary

Backups live in the database's sibling `db_backups` directory. Each is a unique `events-<uuid>.sqlite` snapshot and adjacent JSON metadata. SHA-256 is an integrity check against accidental change; it is not a signature, authenticity guarantee, or protection against an attacker who can replace both files.

Restore is an offline maintenance workflow. The caller must stop all app instances and explicitly pass `maintenance=True`. The process-local lock and maintenance marker block cooperating in-process opens; Windows file replacement also fails safely if another process holds the destination open. The code cannot prove that an older or external process has stopped, so operators must close those processes before restoring. The GUI exposes no restore action.

Retention first returns a dry-run preview. Destructive cleanup requires `confirm=True`, only accepts verified application-managed backups in the controlled directory, protects pre-migration/pre-restore copies, and enforces the requested minimum verified recovery count. Automatic deletion is not scheduled or enabled.

## Not implemented in B1

No credential migration, role management, device policy tables, alert normalization, packet/flow persistence, live IDS integration, or selected-storage export. No GUI restore or retention controls were added. Local SQLite audit rows are operational records, not tamper-proof evidence.
