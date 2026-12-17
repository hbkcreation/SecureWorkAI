# Desktop SQLite Backup, Recovery, and Retention

## Local backup format

`DatabaseManager.backup()` uses SQLite's online backup API to create a consistent snapshot. Work is written first to a private `.partial` file inside the sibling `db_backups` directory. The target is integrity-checked, closed, sized, hashed with SHA-256, and then published under a unique `events-<uuid>.sqlite` name with an adjacent JSON manifest. A crash before manifest publication leaves an unrecognized file that listing ignores; it is not treated as a verified backup.

The manifest contains backup ID, UTC creation time, file name, byte size, SHA-256, schema version, SQLite integrity result, purpose, and protected status. Verification checks the controlled path, file type/header, metadata shape, size, checksum, `PRAGMA integrity_check`, required table/column shape, and supported schema version. SHA-256 detects mismatch but does not authenticate the writer or prevent a user with filesystem access from replacing both files.

The database uses SQLite DELETE journaling. Backups are local only; selected-storage export stays disabled. File names are generated internally. The database, backup folder, backup file, and manifest reject symbolic links/reparse points and path traversal outside the controlled directory.

Protected purposes include `pre-migration` and `pre-restore`. These copies are not eligible for retention deletion.

## Restore workflow

Close the desktop and other database clients. Run `.\.venv\Scripts\python.exe -m app.database.recovery`. Authenticate as a database administrator, choose a verified ID and reauthenticate. Type RESTORE only after checking the selected copy and accepting the loss of later changes. The Windows desktop and recovery CLI use the same exclusive lock. No live replacement is available in the GUI. Restored accounts and passwords revert to snapshot time. All restored sessions are revoked and schedules disabled. A legacy snapshot can require the original legacy account file.

If a maintenance marker remains, stop and preserve the entire data directory including hidden files. With all clients closed, inspect an isolated copy for integrity, foreign keys, migration ledger, latest restore outcome and verified safety snapshot. Confirm the current database authenticates the expected administrator before removing a stale marker offline. If unclear or corrupt, keep the original untouched and recover the verified safety copy to a separate installation for review. Do not guess which image won the interruption. The CLI requires a readable identity database.

1. Stop every SecureWork AI process using the database and call with `maintenance=True`.
2. Verify the managed backup manifest, SHA-256, SQLite integrity, schema version, and required schema before touching the database.
3. Create an exclusive maintenance marker so code using the centralized connection factory refuses new opens; serialize in-process operations.
4. Create a verified protected `pre-restore` snapshot of the current database and record the attempt when an audit table is available.
5. Copy the selected backup to a same-volume staging directory, upgrade a supported older schema on the stage, and validate it.
6. Replace the destination with `os.replace`, reopen and validate, then record the outcome. If post-replacement validation fails, restore the safety snapshot.
7. Remove the maintenance marker. Windows sharing violations fail replacement safely and leave the existing file in place.

The caller must stop other processes. The lock and marker coordinate this implementation's users but cannot force older/external processes to close handles. Windows rejects replacement while handles are open; non-Windows filesystem semantics may differ. A failed restore never silently continues, and safety/pre-migration backups remain protected.

## Retention

`retention_preview(max_age_days, max_backups, minimum_verified)` returns eligible and retained copies and reasons. Protected and unverified files are never deletion candidates. At least the requested number of verified recovery copies remain. Background cleanup starts disabled and can be enabled separately through the Retention page. `apply_retention(preview, confirm=True)` revalidates every candidate against the current managed backup set and audits the attempt/outcome. A false/missing confirmation performs no deletion.

## Audit records

The local `db_audit` table records initialization/migration, backup creation/failure, backup verification, restore attempts/outcomes when an audit table is available, and retention previews/attempts/outcomes. Details contain operation IDs, result classes, and file names only where needed. They must never contain credentials or packet payloads. SQLite audit rows can be edited by a local user with filesystem access and are not tamper-proof; stronger evidence requires a separately designed remote or signed log service.

## Limits

- Disk quotas are unavailable. See DATA_RETENTION.md for opt-in cleanup.
- A filesystem failure can interrupt deletion after some explicitly approved retention candidates; the audit records partial completion where the database remains writable.
- Orphan `.sqlite` files without a manifest are ignored and require manual inspection; automatic deletion of unknown files is intentionally avoided.
- Recovery requires a valid administrator and closed desktop.
