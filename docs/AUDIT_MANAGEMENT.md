# Audit Management

Schema v4 introduces queryable `audit_records` with UTC time, nullable actor, action, object type/ID, outcome, and sanitized JSON diagnostics. Alert creation, assignment, notes, and status changes write audit entries transactionally. `search_audit` requires `audit.view`, applies parameterized filters and bounded pagination, and exposes no write API.

Existing authentication, authorization, user, device, backup, recovery, and migration operations continue to write to the established `db_audit` table. The v4 structured service currently dual-logs alert workflow operations only; it does not claim complete central coverage of older subsystems. Diagnostics must never include passwords/hashes, bearer tokens, SMTP credentials, verification codes, or packet payloads. Local SQLite records are editable by an OS administrator and are not tamper-proof.
