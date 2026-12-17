# Desktop administrator procedures

Review Overview and Health. Resolve storage failures before changes. In Users choose Create user to create a standard account. Select that account before granting or removing a role, resetting a password or changing its status. Enter the current administrator password where prompted. Review the Roles grant matrix. Role and account security changes revoke sessions. The current administrator cannot remove their own privileges or deactivate the last administrator. To revoke another session, select its numeric ID under Sessions and choose Revoke.

Use Devices to change trust or restriction after inspecting activity and decisions. Policies saves a unique key or updates a matching one. Choose a device ID, classification or default (*) and numeric priority. Avoid changing the seeded unknown-device restriction. No Windows device control occurs.

For alerts, select a responder ID, assign it, acknowledge or start investigation, and add notes. Provide a reason to resolve an acknowledged or investigated case or classify a false positive. Check Alert history. Terminal decisions preserve original event records. Keep credentials and payloads out of notes.

Under Backups, create a manual snapshot, verify the selected ID, or configure a schedule in hours. Check recovery validates a copy without replacing anything. Close the application first for recovery and follow DATABASE_BACKUP_RECOVERY.md. Check Maintenance log for errors and last run. In Retention edit individual day thresholds. Zero removes a policy. The automatic option applies globally, including previously configured targets. Use Preview and inspect all counts before Apply preview. See DATA_RETENTION.md for ordering, survivor rules and failure handling.

Passwords and session tokens are excluded from the tables. A failed operation may require a new login or recent authentication. Check history before repeating an operation with uncertain outcome.
