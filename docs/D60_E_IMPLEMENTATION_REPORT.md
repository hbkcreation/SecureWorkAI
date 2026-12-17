# D60-E verified

The original manager supported protected copies, staging, and file-only retention. Version 5 adds the maintenance settings and operation history tables. The new Administration service verifies backup IDs inside the managed directory, records scheduled and manual outcomes, and implements configurable relational cleanup. The desktop and recovery CLI coordinate through a Windows lock. See DATABASE_ADMINISTRATION.md, AUTOMATIC_BACKUP.md, DATABASE_BACKUP_RECOVERY.md and DATA_RETENTION.md.

All 34 focused tests passed. Full discovery ran 295 in 72.157 seconds with 294 passes and the existing Windows privilege skip. Coverage includes missed and overlapping schedules, rollback, open alert preservation, stale maintenance markers, corrupt copies, session rejection, and handle release. Tests used isolated paths. Recovery of a corrupt identity store still requires offline professional intervention. Separate filesystem deletions can partially complete.
