# Desktop security and integration review

The review covered the Windows application, SQLite services and their user-facing entry points. The independent server prototype is outside this desktop release. Evidence includes source review, disposable-database tests, an offscreen Qt workflow and an offline prediction. See FINAL_REGRESSION_REPORT.md and END_TO_END_TEST_REPORT.md for the verification scope.

| Area | Review and corrective action |
|---|---|
| Authentication and access | Kept Argon2id, source selection and generic failures. Cleared login password after use. Bound the database session to its user ID and username. Background permission checks no longer refresh idle time. Interactive checks can update activity. Checked unauthorized and revoked access, membership changes and last-admin protection. |
| Audit | Corrected the v5 mirror for actor, target and failure outcomes. Existing historical summaries are preserved. No credential columns in console projections. |
| SQL and paths | Named views, controlled projections and filter keys, bound values and no arbitrary SQL. Checked URI escaping, database pairing and reparse handling. Path protections still require trusted parent directories. |
| Data changes | Reviewed transactions, foreign keys, staged copies and post-restore validation. Recovery revokes restored sessions and disables schedules. Database retention simulates changes with rollback before authorization. Filesystem changes are separately logged. |
| Secrets and processes | SMTP exceptions use diagnostic codes and class names. No SMTP password in JSON. Inspected workspace executable allowlisting, argument lists and fixed Windows inventory commands. Windows executable search paths and local configuration must be trusted. Prefer absolute approved executable paths. |
| Availability | Fixed ordinary startup falsely recognized as testing when libraries import unittest. Preserved fail-closed test path checks. Bounded alert persistence and model event memory, closed workers and timers, tracked notification workers, limited repeated send attempts and prevented status regression. |
| Detection | Disabled the separate synthetic live route. Rule evidence now includes real endpoints without invented flow fields. Persist before email dispatch and before visual grouping. Monitored metadata excludes packet payloads. |
| Model verification | Loaded the existing project pipeline, checked exact order against the local offline dataset and predicted one held-out row successfully with 42 features. Incomplete live records remain blocked. No training, accuracy estimate or redistribution authorization is implied. |

The first new polling test used two real timestamps within a second. It now seeds an earlier activity timestamp so both unchanged and refreshed behavior are asserted. The repeated focused run passed. The test guard protects supported test entry points and application APIs. It is not an operating system sandbox.

Production database and account digests matched the private baseline, snapshot manifest and read-only integrity checks passed, and model and dataset fingerprints matched. No real migration, retention, traffic capture or message delivery was requested during testing. Residual risks, release qualifications and operator prerequisites appear in SECURITY_LIMITATIONS.md and PRODUCTION_MIGRATION_GUIDE.md.
