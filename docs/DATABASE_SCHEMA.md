# Desktop database schema 5

Use [the complete schema reference](../DATABASE_DOCUMENTATION.md) for current definitions, constraints, indexes, triggers and ER diagram. Version 5 adds maintenance_settings, maintenance_history, endpoint fields on intrusion_alerts, corrected audit attribution and lookup indexes. Earlier descriptions below describe their original migration steps.

## Historical migration notes

This document describes implemented desktop SQLite schema versions 1 through 4. All tables described below are created by the forward-only migration manager.

## Implemented schema version 1

`PRAGMA user_version` is the sole current schema version. `db_migration_history` is the append-only migration ledger checked against it. The old `db_schema_migrations(version)` table, when found, is retained as a legacy marker and is not used as a second current-version source.

### `security_events`

Purpose: existing metadata-only IDS event storage; existing rows are preserved.

| Column | SQLite type | Constraints |
| --- | --- | --- |
| `id` | INTEGER | Primary key, autoincrement |
| `timestamp` | TEXT | NOT NULL, UTC ISO timestamp from producer |
| `severity` | TEXT | NOT NULL |
| `prediction` | TEXT | NOT NULL |
| `attack_probability` | REAL | Nullable |
| `source_ip`, `destination_ip` | TEXT | NOT NULL |
| `source_port`, `destination_port` | INTEGER | Nullable |
| `protocol` | TEXT | NOT NULL |
| `flow_duration` | REAL | NOT NULL |
| `packet_count`, `byte_count` | INTEGER | NOT NULL |
| `flow_id` | TEXT | NOT NULL |
| `message` | TEXT | NOT NULL |

There are no foreign keys or uniqueness constraints in the existing event contract. Index: `idx_security_events_timestamp(timestamp DESC, id DESC)`. Retention: no automatic deletion is implemented. Privacy: endpoint and event metadata can be sensitive; raw packet payloads are not stored.

### `db_migration_history`

Purpose: audit which numbered migrations were applied.

| Column | SQLite type | Constraints |
| --- | --- | --- |
| `version` | INTEGER | Primary key, CHECK `version > 0` |
| `name` | TEXT | NOT NULL |
| `applied_at_utc` | TEXT | NOT NULL |
| `checksum` | TEXT | NOT NULL; SHA-256 fingerprint of the versioned migration signature |

No foreign keys or secondary indexes. Application code appends rows and retains them for the lifetime of the database; SQLite does not make the table tamper-proof. It contains no user or network content.

### `db_audit`

Purpose: local administrative operation log. Legacy four-column tables are retained and extended with nullable `details` if needed.

| Column | SQLite type | Constraints |
| --- | --- | --- |
| `id` | INTEGER | Primary key |
| `timestamp` | TEXT | NOT NULL, UTC |
| `action` | TEXT | NOT NULL; fresh schema checks non-empty |
| `affected` | INTEGER | NOT NULL; fresh schema checks nonnegative |
| `details` | TEXT | Nullable JSON without secrets or packet contents |

No foreign keys or indexes. No automatic retention is enabled. Local records can be modified by a user with filesystem access and do not provide tamper-proof evidence.

## Implemented schema version 2: identities and access control

All timestamps are UTC ISO-8601 text. `PRAGMA user_version=2` and migration-history version 2 identify the schema. The migration adds identity structure and built-in roles only; it does not import credentials from `accounts.json`.

### `users`

| Column | Type | Constraints and use |
| --- | --- | --- |
| `user_id` | INTEGER | Primary key, autoincrement |
| `username` | TEXT | Required display spelling |
| `normalized_username` | TEXT | Required, unique case-folded key |
| `password_hash` | TEXT | Required Argon2id hash; never returned by ordinary service queries |
| `status` | TEXT | `active`, `inactive`, or `locked` |
| `created_at_utc`, `updated_at_utc` | TEXT | Required timestamps |
| `last_login_at_utc` | TEXT | Nullable successful-login timestamp |
| `password_changed_at_utc` | TEXT | Required timestamp |
| `failed_login_count` | INTEGER | Nonnegative counter |
| `locked_until_utc` | TEXT | Nullable temporary lockout deadline |
| `session_version` | INTEGER | Nonnegative; increments to invalidate sessions after security changes |

Index: `(status, normalized_username)`. Deactivation is preferred to deletion so audit relationships remain useful.

### `roles`, `permissions`, `user_roles`, `role_permissions`

- `roles(role_id INTEGER PRIMARY KEY, role_key TEXT UNIQUE NOT NULL, description TEXT NOT NULL)` stores `administrator`, `security_analyst`, `standard_user`, and `auditor`.
- `permissions(permission_id INTEGER PRIMARY KEY, permission_key TEXT UNIQUE NOT NULL, description TEXT NOT NULL)` stores named capabilities. Authorization uses a deny-by-default role join.
- `user_roles(user_id, role_id, granted_at_utc, granted_by)` has a composite primary key, cascading user FK, restricted role deletion, nullable grantor FK, and role index.
- `role_permissions(role_id, permission_id)` has a composite primary key and cascading FKs.

Permission keys: `dashboard.view`, `events.view`, `alerts.view`, `alerts.manage`, `devices.view`, `devices.register`, `devices.status.manage`, `device_policies.manage`, `network_metadata.view`, `network.capture.manage`, `ids.manage`, `workspace.manage`, `website_filter.manage`, `email_alerts.manage`, `usb_policy.manage`, `audit.view`, `users.manage`, `roles.manage`, `database.health.view`, `database.backup.create`, `database.retention.preview`, `database.retention.apply`, and `database.maintenance`. The role matrix is in `DATABASE_AUTHENTICATION_RBAC.md`.

### `authentication_history`

Stores `authentication_id`, nullable `user_id`, normalized username, UTC time, outcome (`success`, `failure`, `locked`), and a non-secret reason code. User deletion sets the reference to NULL. Indexes support time and user/time searches. Passwords, hashes, raw credential input, and IP addresses are never recorded.

### `sessions`

Stores the user FK, unique SHA-256 `token_hash`, created/last-activity/expiry/reauthentication UTC timestamps, nullable revocation time, and the user session version captured at creation. The bearer token exists only in memory. Expired sessions are revoked and retained for audit.

### `identity_state`

One row (`singleton=1`) records the authoritative credential source (`legacy` or `database`), activation timestamp, and preserved credential-recovery copy name. It prevents accepting credentials from both sources. It starts as `legacy`; only the explicit migration command activates database authentication.

Authentication, account lifecycle, role, password, session, and migration operations are recorded in `db_audit`. Local audit rows are not tamper-proof against a filesystem administrator.

## Device and network tables (schema v3)

- `devices`: classification, optional display label, trust/restriction/connection state, first/last seen, and creation/update UTC timestamps. Trust and restriction are distinct values. `created_by` references the creating account.
- `device_identifiers`: identifier type plus SHA-256 hash, first/last seen, and device FK. Raw PNP IDs, MAC addresses, and interface GUIDs are not persisted. Hashing reduces direct exposure but does not make spoofable identifiers authentic.
- `device_policies`: unique policy key, target (`default`, device ID, or classification), decision (`allow`, `restrict`, `block`), integer priority, active flag, timestamps, and creator/updater. Higher priority wins; equal-priority ties resolve to the more restrictive decision (`block`, then `restrict`, then `allow`). The seeded unknown-device default is `restrict`.
- `device_policy_decisions`: device and policy references, result, reason code, application/OS enforcement marker, timestamp, and actor. Current service decisions always use `application_recorded`.
- `device_activity`: registration, connection, trust, restriction, and policy-decision events with timestamp, nullable actor/device references, and constrained JSON detail.
- `monitoring_sessions`: opaque session key, optional device reference, hashed interface identifier and display label, lifecycle timestamps/status, packet/flow/drop counters, safe error code, and starter. There is no interface credential field.
- `network_flows`: opaque flow ID and monitoring-session FK, validated source/destination IP and optional ports, protocol, packet/byte counts, first/last seen, duration, and optional security-event FK. No raw packet or application payload field exists.

Indexes support device state/classification, identifier lookup, policy matching, activity/decision history, monitoring status/time, and flow session/endpoints/protocol/time. Foreign-key enforcement is configured on every connection. CHECK constraints bound enums, counters, ports, and identifiers.

## Security operations tables (schema v4)

Version 4 extends the existing `security_events` table with unique `event_uid`, `category`, `event_source`, optional `rule_id`, optional `device_id`, `monitoring_session_id`, and `network_flow_id` foreign keys, plus `detection_method`. Existing rows keep their integer IDs and receive a deterministic legacy UID/provenance. New service writes assign random unique UIDs. Indexes support category/severity time queries. Detection metadata does not include payload content.

- `intrusion_alerts`: one event FK (`ON DELETE RESTRICT`), unique dedupe key, severity, title, status, optional assignee, creation/update timestamps, and resolution reason. Status is constrained to new/acknowledged/investigation/resolved/false_positive.
- `alert_status_history`: append-style transition history with actor, prior/next status, timestamp, and reason.
- `alert_assignments`: assignment changes with assignee, actor, and timestamp.
- `alert_notes`: separate bounded investigation notes with actor/time, independent of immutable event evidence.
- `alert_notifications`: alert FK, channel, request/attempt times, delivery state, 0â€“3 attempts, safe diagnostic code, and unique dedupe key.
- `audit_records`: actor, action, target, outcome, UTC timestamp, sanitized JSON details. Indexes support time, actor/time, and target queries.

Alert/event foreign keys use restrictive deletion so evidence is retained. Notification/audit JSON must not contain credentials or packet contents. Service query bounds are 500 rows. SQLite file-level administrators can still edit local records; no tamper-proof claim is made.

## Remaining design ideas

The following shapes remain future design ideas and are not implemented in schema v4:

| Table | Purpose and planned columns | Keys, checks, indexes | Retention and privacy |
| --- | --- | --- | --- |
| `security_events` | Existing detection metadata; B1 keeps the event table contract. Network flow rows may optionally refer to event IDs. | Existing PK/index; optional nullable FK is on `network_flows.event_id`; event rows are unchanged. | Retention pending policy; never add payload storage. |
| `ml_models` | Model registry metadata: `model_id INTEGER`, `name TEXT`, `version TEXT`, `artifact_sha256 TEXT`, `feature_schema_hash TEXT`, `compatibility_state TEXT`, `created_at_utc TEXT`, `active INTEGER` | PK; UNIQUE name/version; CHECK active boolean/state enum; indexes active and schema hash | Keep metadata while model/artifact is referenced; model bytes remain in current model storage. Never bypass the 42-feature gate. |
| `application_settings` | Non-secret typed settings: `setting_key TEXT`, `value_json TEXT`, `updated_at_utc TEXT`, `updated_by INTEGER` | PK key; nullable FK user; CHECK valid JSON where SQLite JSON support is available; index updater/time | Keep current value and limited history only if needed; SMTP/API/password secrets remain outside this table. |
| `backup_history` | Optional indexed backup catalog: `backup_id TEXT`, `created_at_utc TEXT`, `file_name TEXT`, `size_bytes INTEGER`, `sha256 TEXT`, `schema_version INTEGER`, `purpose TEXT`, `protected INTEGER`, `verified_at_utc TEXT`, `status TEXT` | PK backup_id; UNIQUE file_name; CHECK size/version nonnegative and protected boolean; indexes created time/status | Must not be the sole backup metadata source; retention must protect minimum verified copies. B1 uses adjacent JSON manifests instead. |
| `retention_policies` | Explicit policy configuration: `policy_id INTEGER`, `target TEXT`, `max_age_days INTEGER`, `max_count INTEGER`, `minimum_verified INTEGER`, `enabled INTEGER`, `updated_at_utc TEXT` | PK; UNIQUE target; CHECK positive values and enabled boolean | Policy changes are audited; automatic deletion remains disabled until separately authorized. |

## Relationships

```mermaid
erDiagram
    USERS ||--o{ USER_ROLES : receives
    ROLES ||--o{ USER_ROLES : grants
    USERS o|--o{ DEVICES : registers
    DEVICES ||--o{ DEVICE_IDENTIFIERS : identified_by_hash
    DEVICES ||--o{ DEVICE_ACTIVITY : records
    DEVICES o|--o{ DEVICE_POLICY_DECISIONS : receives
    DEVICE_POLICIES o|--o{ DEVICE_POLICY_DECISIONS : evaluates
    DEVICES o|--o{ MONITORING_SESSIONS : monitored_in
    MONITORING_SESSIONS ||--o{ NETWORK_FLOWS : summarizes
    SECURITY_EVENTS o|--o{ NETWORK_FLOWS : optional_reference
    SECURITY_EVENTS o|--o{ INTRUSION_ALERTS : may_raise
    INTRUSION_ALERTS ||--o{ ALERT_STATUS_HISTORY : changes
    INTRUSION_ALERTS ||--o{ ALERT_ASSIGNMENTS : assigned
    INTRUSION_ALERTS ||--o{ ALERT_NOTES : investigated
    INTRUSION_ALERTS ||--o{ ALERT_NOTIFICATIONS : notifies
    USERS o|--o{ AUDIT_RECORDS : acts
```

Schema v3 adds the device and monitoring relationships shown above. Existing security event rows are not rewritten; flow-to-event links remain nullable and are not populated by the current live flow callback.
