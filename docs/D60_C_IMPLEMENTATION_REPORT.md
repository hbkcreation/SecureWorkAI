# D60-C Implementation Report

Date: 2026-12-15

## 1. Inspection findings

D60-B left SQLite schema v2, the forward-only migration manager, authentication/RBAC services, read-only USB adapter verification, network capture, packet pipeline, bidirectional `CompletedFlow` aggregation, and payload-free event storage in place. The RBAC catalog already included device viewing, device-policy management, network metadata viewing, and capture lifecycle permissions. It did not yet include device registration/status-change permissions, inventory/policy services, network session/flow tables, or a database flow sink. The existing dashboard already had asynchronous workers and a network status page suitable for integration.

The workspace contained unrelated prior changes and untracked project assets. They were preserved. No production credentials, models, or database data were modified.

## 2. Files created and modified

- `app/database/manager.py`: schema v3 migration, permission grants, backup/restore validation for v3.
- `app/security/device_management.py`: device inventory, hashed identifiers, policy decisions, audit, retention preview, monitoring-session APIs, validated bounded batch writer, and paged metadata reads.
- `app/security/flow_aggregator.py`: bounded active-flow capacity with oldest-flow finalization on pressure.
- `app/ui/dashboard_window.py`: observe the approved USB network adapter, asynchronously display inventory/activity and persisted flow/session summaries, start and close metadata sessions with monitoring, enqueue flow summaries from the existing callback.
- `tests/test_database_manager.py`: v3 expectations and a clean v0 migration fixture.
- `tests/test_device_management.py`: new isolated migration, inventory, policy, metadata, queue, retention, failure, RBAC, concurrency, and validation tests.
- `tests/test_live_ids.py`: active-flow capacity regression coverage.
- Updated `docs/DATABASE_SCHEMA.md`, `docs/DATABASE_MIGRATIONS.md`, and `docs/DATABASE_AUTHENTICATION_RBAC.md`.
- Created `docs/DEVICE_MANAGEMENT.md`, `docs/DEVICE_POLICY_MANAGEMENT.md`, and `docs/NETWORK_DATABASE_INTEGRATION.md`.

## 3. Schema version 3

The migration `device_network_metadata` follows v1 and v2 in order and takes the manager's protected, verified pre-migration snapshot for existing databases. It preserves event and identity rows. The new tables are:

- `devices`: classification, optional display name, trust/restriction/connection state, first/last-seen and create/update times, nullable creator FK.
- `device_identifiers`: device FK, identifier kind, only a domain-separated SHA-256 digest, and first/last-seen times; unique kind/hash.
- `device_policies`: unique key, target kind/value, allow/restrict/block action, bounded priority, active flag, timestamps, nullable creator/updater FKs.
- `device_policy_decisions`: nullable device/policy/actor FKs, result, reason, enforcement marker, timestamp.
- `device_activity`: nullable device/actor FKs, constrained activity type, timestamp, JSON details.
- `monitoring_sessions`: opaque session key, optional device FK, hashed interface identifier, label, start/end, state, stop reason, packet/flow/drop counts, error code, starter FK.
- `network_flows`: flow key, session FK, canonical IPs, optional constrained ports, protocol, packet/byte counts, first/last-seen, duration, nullable event FK.

Indexes cover device state/classification and identifiers; policy match; device activity/decision history; session time/status; and flow session, endpoints, protocol, and time. CHECK constraints validate enums, lengths, counters, ports, and time ordering. There is no raw packet or payload column. A NULL `network_flows.event_id` is retained unless a caller has a supported event relationship; the current live callback does not invent one.

## 4. Device and policy services

`DeviceManagementService` supports registration/deduplication, lookup by supplied identifiers, bounded searchable lists, paged searchable per-device history, connection state transitions, summaries, authorized trust/restriction changes, policy create/update/activation, policy evaluation, decision history, and retention preview. Raw PNP, MAC, interface GUID, and application IDs are not stored. These inputs can still be spoofed; they are identifiers for local correlation, not proof of device identity.

The seeded `default_unknown_restrict` policy applies to unknown-classification devices. Device and classification matches take precedence over the unknown default; highest priority wins and equal-priority ties choose the more restrictive outcome (`block`, `restrict`, then `allow`). Without a matching policy, untrusted/restricted devices resolve to `restrict`. The decision marker is `application_recorded`. No Windows device blocking or removable-storage blocking was implemented or claimed. Existing USB approval restrictions remain in force for capture startup.

## 5. Network database integration and resources

On capture start, the dashboard creates an authorized `monitoring_sessions` row. Capture startup failure closes that row as failed. The existing capture remains configured with packet storage disabled. The existing aggregator callback writes only completed flow metadata to `NetworkMetadataStore`; it does not retain or serialize packet objects or content. Capture stop joins the capture, finalizes flows, drains the writer queue, and closes the session with counters and stop/failure diagnostics.

The flow queue is bounded at 5,000 records by default, writes batches of up to 100 every 250 ms, and uses the existing SQLite locking/connection layer. Queue overflow, validation rejection, and database batch failure increment a per-session dropped count and remain observable. Batch writes run outside the UI thread. The active-flow aggregator and network monitor each cap their own tracked entries at 100,000; aggregator capacity evictions are emitted as completed summaries. The dashboard uses Qt workers for inventory and metadata reads and shows status, recent activity/flows/sessions, and queue drops.

Storage failure is visible in logs/dashboard status and marks the session failed where SQLite can be updated. If SQLite remains unavailable, summaries cannot be persisted and are not retried after process exit. Capture/IDS continue operating after a completed-flow batch write failure. A failure creating the session prevents capture startup, so no untracked capture silently begins.

## 6. RBAC, auditing, privacy, and retention

Schema v3 adds `devices.register` (administrator/security analyst) and `devices.status.manage` (administrator). Existing `devices.view`, `device_policies.manage`, `network_metadata.view`, and `network.capture.manage` are enforced at service entry. Expired/revoked sessions are rejected by the existing IdentityService permission check. Denial audits contain no raw session tokens. Registration, device changes, policy mutations/decisions, and monitoring start/stop/failure are recorded in `db_audit`; raw identifiers are omitted.

Device activity and network endpoint/timing/volume data can identify a person or reveal usage. Identifier hashes can be correlated and do not provide authenticity. Interface labels are retained for UI readability. Operators should protect the SQLite/backup directories with Windows ACLs and collect only required metadata.

`retention_preview` accepts per-table age limits (defaults: 90 days device activity, 30 days flows, 90 days monitoring sessions, 180 days policy decisions) and reports candidate counts under `database.retention.preview`. It performs no deletion and does not automatically apply a retention plan. Selected-storage export stays disabled.

## 7. Actual tests and checks

- Focused device/network service tests: 9 passed.
- Focused database-manager tests: 18 passed.
- Focused live IDS tests with `SECUREWORK_TEST_MODE=1` and a temporary DB: 20 passed; compatibility-gate cases remained green.
- Exact requested full-suite command, `.venv\Scripts\python.exe -m unittest discover -s tests -v`: 281 tests, zero failures/errors, one existing Windows symlink-creation skip.
- Full suite with ResourceWarning enabled: 281 tests, zero failures/errors, one existing Windows symlink-creation skip. No `ResourceWarning` was emitted.
- `pip check`: passed; no broken requirements.
- `git diff --check`: passed (Git may print pre-existing line-ending conversion notices).
- Production SQLite and account-file hashes still match their recorded pre-test baselines. Contents and hash values were not printed.
- Existing recovery snapshot `data/db_backups/events-f92be5fa104440adb5a487c5b646bd4c.sqlite` remains present. No real DB/credential migration occurred.

## 8. Security limitations and blockers

- Database policy status is an application decision only; Windows-level device enforcement and removable-storage enumeration are not implemented.
- Device hashes are deterministic local correlation values, not strong identities.
- Current packet metadata extraction is IPv4-focused. No IPv6 support is claimed.
- Network metadata may be sensitive; SQLite and its audit log remain locally editable by an OS-level administrator.
- Retention is preview-only. A future authorized retention workflow must decide legal age limits and deletion approvals.
- Policy mutation has a service API but no dedicated policy-management GUI. The full DBMS administration GUI remains assigned to D60-F.
- Optional flow/event linking is schema-supported but is not populated without an actual supported relationship.

## 9. D60-C result and next milestone

D60-C database, service, dashboard-summary, and regression-test scope is implemented. The next milestone should define device enforcement requirements and evidence before any Windows control is attempted, then add an authorized policy-management UX and operational retention approval. Do not enable OS blocking or selected-storage export based on these database labels alone. No D60-D work was started; no commit or push was made.
