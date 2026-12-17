# Desktop database administration

Use a database administrator session for maintenance. Schema 5 adds maintenance_settings (one row of UTC deadlines, last success, last failure, interval and retention configuration) and maintenance_history (time, actor, operation, outcome and safe JSON). Existing database.backup.create covers inventory, manual creation, and verification. Schedule changes also require database.maintenance. Retention uses database.retention.preview and database.retention.apply. Recovery uses database.maintenance. Configuration checks recent authentication. Deletion asks for the current password and explicit confirmation.

Manual and scheduled copies use SQLite backup, a private partial file, integrity and schema checks and a SHA-256 manifest. A SQLite writer reservation serializes due checks and snapshot creation. The maintenance log records administration results. Verify copies after creation and before recovery. An administrator of the computer can change the database or both files of a backup. Protect the whole data directory with Windows permissions. Backups contain credential hashes and personal metadata.

See AUTOMATIC_BACKUP.md, DATA_RETENTION.md and DATABASE_BACKUP_RECOVERY.md.
