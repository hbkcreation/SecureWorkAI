# Controlled desktop migration and rollback

No production migration or real credential import was performed. A fresh install is a separate process. Never use first-run provisioning to replace an existing identity source.

1. Obtain operator authorization and a maintenance window. Inventory the active version, account source, last successful sign-in and paths. Stop the desktop, scheduler and external SQLite clients. Resolve maintenance markers with DATABASE_BACKUP_RECOVERY.md first.
2. Secure a separate offline copy of the entire installation, accounts, configuration, database and associated journal files, backup directory and manifests. Protect access, record private SHA-256 values, and check restore and disk space on an isolated copy. Keep the previous application version. Stop on mismatch.
3. Rehearse on a private clone with network actions disabled. Verify SQLite integrity, foreign keys, event counts, account status and migration ledger before and after. Reject unknown versions. Reserve space for protected pre-migration copies. Keep a second rollback copy outside automatic cleanup.
4. Only in the approved maintenance window, run the documented explicit schema upgrade in INSTALLATION_GUIDE.md. Supported older schemas advance to 5. Never manually change user_version. For an existing legacy installation, separately run `.\.venv\Scripts\python.exe -m app.security.migrate_accounts` only when import is authorized. Name an existing administrator and type MIGRATE after review. This activates database authentication and retains protected recovery material. Skip import when database authentication is active.
5. Check schema, ledger 1 through 5, integrity, foreign keys, baseline rows, role assignments, administrator and standard sign-in, audit entries and backup verification. Review scheduling separately. Reopen access only if all checks pass.

## Rollback

On failure keep clients stopped. Preserve failed state and logs securely. Check whether a transaction rolled back before considering any replacement. For logical recovery under the new release, follow DATABASE_BACKUP_RECOVERY.md with a verified copy and current administrator access. Restoring an older image through the current tool upgrades its stage. To return to older software, restore the matching complete pre-change installation and identity source into a separate restricted location, validate hashes, integrity and access with the old version, then switch over offline. Reconcile later writes separately. Never open the upgraded file with older code or overwrite the only good copy.
