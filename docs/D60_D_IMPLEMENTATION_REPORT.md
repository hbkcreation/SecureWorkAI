# D60-D Implementation Report

Date: 2026-12-15

## Inspection findings

The project already had a forward-only SQLite schema through v3, payload-free IDS event rows, database authentication and session RBAC, device/network metadata, rule detections, an experimental dashboard ML path, an email notifier, and in-memory alert UI. Existing alerts did not share a normalized persisted lifecycle. The exact 42-feature IDS contract was already enforced in `IDSService`; the experimental `LiveMLAnalyzer` is a separate unqualified path. Existing DB audit writes were spread across identity, device, and database services. There were unrelated modified and untracked files before this milestone; they were preserved. No commit or push was made.

## Changes

- `app/database/manager.py`: schema v4 forward migration, indexes, event provenance columns, alert/history/assignment/note/notification/audit tables, permissions, audit mirror triggers, restore-schema validation, and structured record counts.
- `app/security/event_store.py`: stable event UIDs for new writes, `legacy` provenance for compatibility writes, duplicate-safe qualified IDS event insertion, transactional alert creation, and no payload storage.
- `app/security/security_operations.py`: authorized event search/statistics; alert creation/list/counts/transitions/assignment/notes/history; deduplicated rule alert persistence; notification history; and authorized audit search.
- `app/security/ids_service.py`: persists only after the current compatibility-gated prediction returns.
- `app/security/alert_email.py`: bounded 64-item in-flight capacity, nonblocking UI submission, up to three attempts, safe diagnostic status, and delivery callbacks.
- `app/ui/dashboard_window.py`: persisted event/alert counts, recent persisted alerts, and asynchronous rule-alert writes and email delivery history.
- Tests: `tests/test_security_operations.py`, `tests/test_schema_v3_upgrade.py`; updated schema-version expectations and legacy-fixture cleanup.
- Docs: security event, alert, audit, notification guides; schema/migration/RBAC updates.

## Schema and behavior

Schema version 4 follows v3. Existing `security_events.id` and original evidence columns remain unchanged. Added fields include unique `event_uid`, category, event source, rule ID, optional device/session/flow references, and detection method. Legacy events are backfilled as `legacy-<id>` with legacy provenance. Added tables: `intrusion_alerts`, `alert_status_history`, `alert_assignments`, `alert_notes`, `alert_notifications`, and `audit_records`. Alert evidence may reference a security event, or represent a rule alert directly with a real rule ID and observed endpoints/description; unavailable packet/flow measures are not fabricated.

The alert lifecycle supports new → acknowledged/investigation/false-positive; acknowledged → investigation/resolved/false-positive; investigation → acknowledged/resolved/false-positive. Terminal states cannot transition again. Resolution requires a reason. Assignment targets must be active accounts. Mutations check active identity sessions and specific permissions.

Qualified IDS detections preserve the existing 42-feature compatibility gate and confidence range validation; event and alert insertion is transactional. Rule IDs PORT_SCAN, SYN_FLOOD, and HIGH_RATE are persisted from existing detections using a background worker and a one-minute source/target/rule correlation key. The unqualified experimental dashboard ML path remains display-only and does not produce persisted qualified evidence.

New `db_audit` entries are mirrored into structured `audit_records` by a sanitized trigger; event insertions write detector provenance only. Alert workflow actions write structured audit records transactionally. Secrets and raw network payloads are excluded. Local SQLite audit records remain editable by an OS administrator.

The existing notifier is rate-limited and asynchronous. Its in-flight work is bounded at 64, and failures receive up to three attempts. Delivery history is updated for persisted rule alerts. SMTP acceptance is not recipient confirmation; non-rule notifications without a persisted alert link are not represented yet. Notification settings have a permission key, but no new settings-management UI was added.

## Verification

- Focused security operations: 7 passed.
- Focused schema v3 upgrade: 1 passed.
- Focused database manager: 18 passed.
- Focused email and dashboard alert tests: 16 passed.
- Exact full suite: 289 tests, 0 failures, 0 errors, 1 existing Windows symlink privilege skip.
- ResourceWarning-enabled full suite: 289 tests, 0 failures, 0 errors, 1 existing skip; no `ResourceWarning:` was emitted.
- `pip check`: no broken requirements.
- `git diff --check`: passed; Git reported its existing LF-to-CRLF working-copy notices.
- Production SQLite and account-file hashes matched the recorded pre-D60-D baselines after tests. The existing recovery snapshot was confirmed present by direct directory enumeration. Tests used disposable paths and mocked email; no real e-mail was sent.

## Limitations and next milestone

- Rule detections and qualified IDS events are persisted. Experimental synthetic-model alerts remain unqualified and display-only.
- Dashboard displays persisted counts and a recent alert list; full event filtering, interactive alert lifecycle controls, and notification settings UI remain future UX work.
- Notification persistence is linked for rule alerts; other alert sources need explicit correlation IDs.
- Audit records are local SQLite records, not tamper-proof. Legacy DB audit history is not retroactively transformed into detailed structured records.
- Event/alert writes execute off the GUI thread for rule detections; the IDS event save remains synchronous in its existing packet-processing worker path. Its failures are logged. A separate bounded event-writer queue and dropped-event counter remain future reliability work.
- Retention policy, production migration, true email delivery validation, and Windows device blocking remain out of scope. No D60-E work was started.

Recommended next milestone: D60-E should first settle audit-retention and notification delivery requirements, then add authorized event/alert workflow controls and complete bounded asynchronous IDS event persistence without changing feature compatibility rules.

