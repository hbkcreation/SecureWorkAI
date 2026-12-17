# SecureWork AI D60 desktop delivery

D60-E backup, recovery and retention, D60-F administration GUI, D60-G security and regression verification, and D60-H desktop source packaging are the four delivery milestones. See the individual implementation reports and [architecture diagrams](FINAL_PROJECT_REPORT.md).

## Implemented scope

A PySide6 desktop uses role-aware services, bounded capture and rule workers, a scheduler, a shared SQLite manager and offline maintenance tools. Four roles and 29 grants cover identity, administration, application controls and incident handling. Features include local setup, explicit legacy import, Argon2id login, lockout, session expiry and revocation, local audit, approved app launcher, optional website filtering, adapter verification, device policy records, flow metadata, rule detection, offline model support, alert assignment and investigation, email preferences and attempts, health checks, migrations, verified snapshots, scheduled backups, policy preview and cleanup and staged recovery.

The Database page has 14 areas across 21 selectable views. They cover overview, users, roles and permissions, sessions, devices, policies, network history, events, alerts, notifications, audit, backups, retention and health. See [user procedures](DBMS_GUI_USER_GUIDE.md).

Schema 5 contains 26 application tables. The [schema reference](../DATABASE_DOCUMENTATION.md) contains complete SQL and relationships.

| Area | Tables |
|---|---|
| Foundation | security_events, db_migration_history, db_audit |
| Identity | users, roles, permissions, user_roles, role_permissions, sessions, authentication_history, identity_state |
| Devices and monitoring | devices, device_identifiers, device_activity, device_policies, device_policy_decisions, monitoring_sessions, network_flows |
| Response | intrusion_alerts, alert_assignments, alert_status_history, alert_notes, alert_notifications, audit_records |
| Administration | maintenance_settings, maintenance_history |

## Verification and limits

Both final runs executed 308 tests each, 307 passed, zero failed, zero errors and one existing WinError 1314 symlink privilege skip. No ResourceWarning. pip check, compileall, diff checks and offline hash-checked dependency resolution passed. Independent offscreen provisioning, sign-in, navigation, backup and shutdown passed using the existing virtual environment. [Full results](FINAL_REGRESSION_REPORT.md).

Private SHA-256 comparisons matched for the production database and credential file. The original recovery snapshot remained present and passed manifest and SQLite integrity verification. Model and dataset fingerprints were unchanged. No real migration or import took place.

Review findings addressed idle session extension, actor binding, audit target mapping, test guard startup, rule-to-email ordering and synthetic live inference. Local administrators retain file control. Device blocking at Windows level is absent. Live ML stays gated and selected-storage export blocked. Model assets and datasets are excluded. Only persisted rule alerts have correlated email attempts. See [limitations](../KNOWN_LIMITATIONS.md).

One synthetic trial measured 22.82 ms search, 23.67 ms second page, 2200.96 ms for 100 event saves, 316.65 ms for 10 alerts, 407.79 ms for 20 mixed operations, 174.12 ms for 500 flows, 78.73 ms backup, 63.82 ms verification, 33.02 ms preview, 114.11 ms panel load, 1.17 ms idle panel shutdown and 3.83 MiB RSS growth. See [conditions](PERFORMANCE_TEST_REPORT.md).

## Distribution

The distribution path is `release/SecureWork_AI_Final_DBMS.zip`. 

- Archive size is 348,642 bytes across 144 members.
- SHA-256 is `1974782cfd49b7e010198336c569d4fa7f4d461a8f000900fdb98b51f66a5e49`.
- The adjacent .zip.sha256 file matches an independent PowerShell Get-FileHash calculation. CRC checks, individual sizes and digests and internal Markdown links passed. The manifest omits its own digest.
- Both the staged installation and a clean extraction passed the offscreen Qt smoke test and pip check. The existing .venv supplied the interpreter and dependencies. Each smoke run used a separate temporary application root and synthetic administrator. The final digest is recorded outside the ZIP to avoid self-reference.

For a fresh Windows x64 installation extract to a private folder and run

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-win-cp314-x64.lock
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m app.database.setup
.\.venv\Scripts\python.exe -m app.main
```

For existing installations use [the migration and rollback guide](PRODUCTION_MIGRATION_GUIDE.md) with prior offline backups. Never provision over existing data. This source release is suitable for controlled local evaluation. Real deployment requires site-specific access controls, hardware and recovery validation and independent review.

## Final publication check

After removing the installer dependency from the Windows icon test fallback, full source discovery took 85.996 seconds and full verbose warning-enabled discovery in a new ZIP extraction took 81.490 seconds. Each ran 308 tests with 307 passes and the one existing Windows symlink privilege skip. No ResourceWarning, failures or errors. The application code was unchanged by the test fixture correction.
