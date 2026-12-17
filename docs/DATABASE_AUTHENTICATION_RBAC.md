# Authentication, RBAC, and Desktop Sessions

## Current authentication sources

The legacy account document contains Argon2id hashes and remains untouched until an operator uses the explicit migration command. `identity_state.active_source` selects exactly one authority. When it is `legacy`, only `LocalAccountStore` is consulted and the database is checked read-only for transition state. When it is `database`, only the SQLite user service is consulted. Database authentication failure never falls back to the legacy file.

Credential import requires an existing account explicitly selected as the first administrator. Other imported accounts become `standard_user`; there is no default account or password. See `PRODUCTION_MIGRATION_GUIDE.md` for the controlled procedure.

## Role-permission matrix

Derived from a fresh schema 5 database. A dash indicates no grant. A role change invalidates active sessions. These grants never bypass feature compatibility gates. Sessions and authentication history require users.manage. Notifications history uses alerts.view. Device decisions use devices.view. Backup scheduling also requires database.maintenance.

| Permission | administrator | security_analyst | standard_user | auditor |
|---|---|---|---|---|
| alerts.acknowledge | Yes | Yes | - | - |
| alerts.assign | Yes | Yes | - | - |
| alerts.false_positive | Yes | Yes | - | - |
| alerts.investigate | Yes | Yes | - | - |
| alerts.manage | Yes | Yes | - | - |
| alerts.resolve | Yes | Yes | - | - |
| alerts.view | Yes | Yes | - | Yes |
| audit.view | Yes | - | - | Yes |
| dashboard.view | Yes | Yes | Yes | Yes |
| database.backup.create | Yes | - | - | - |
| database.health.view | Yes | Yes | - | Yes |
| database.maintenance | Yes | - | - | - |
| database.retention.apply | Yes | - | - | - |
| database.retention.preview | Yes | - | - | - |
| device_policies.manage | Yes | - | - | - |
| devices.register | Yes | Yes | - | - |
| devices.status.manage | Yes | - | - | - |
| devices.view | Yes | Yes | - | Yes |
| email_alerts.manage | Yes | - | - | - |
| events.view | Yes | Yes | - | Yes |
| ids.manage | Yes | Yes | - | - |
| network.capture.manage | Yes | Yes | - | - |
| network_metadata.view | Yes | Yes | - | Yes |
| notifications.manage | Yes | - | - | - |
| roles.manage | Yes | - | - | - |
| usb_policy.manage | Yes | - | - | - |
| users.manage | Yes | - | - | - |
| website_filter.manage | Yes | - | - | - |
| workspace.manage | Yes | - | Yes | - |

## Authentication controls

- Argon2id remains the only accepted password-hash type. Existing encoded hashes are validated and copied unchanged; plaintext passwords are neither requested nor inferred during import.
- New passwords require at least 12 characters and are passed to Argon2id in memory only. Stored hashes are upgraded only through Argon2's `check_needs_rehash` after successful login.
- Login responses are generic. Failed, locked, successful, and reauthentication events record only normalized username, user ID where known, time, outcome, and a reason code. Passwords, password hashes, and IP addresses are omitted.
- The default lockout is five consecutive failures for ten minutes. It is temporary, revokes existing sessions at threshold, and a successful login clears the counter. Unknown normalized usernames are rate-limited through authentication history.
- Password changes verify the current password and revoke the user's sessions. Administrator resets, account changes, and role changes require recent reauthentication. Reauthentication expires after five minutes.

## Session lifecycle

Successful database authentication creates a 256-bit random URL-safe token in memory and stores only its SHA-256 hash in `sessions`. The row contains user ID, creation, last activity, maximum expiry, reauthentication time, revocation time, and the user's session version. Defaults are 30 minutes of inactivity and a 12-hour maximum lifetime.

Logout revokes the session. App input updates last activity; a timer checks expiry and revocation. Each permission check re-reads account status, session version, role grants, and permissions from SQLite. Deactivation, lockout, password changes, or role changes revoke active sessions and increment the session version. Expiration records revocation when checked. Configured retention can later remove expired sessions and aged audit rows.

## Local administrator boundary

This is an application authorization boundary for ordinary SecureWork AI operations. A user with control of the local operating-system account, process, or database file can inspect or modify local data, patch the application, or bypass its checks. SQLite audit rows are not tamper-proof. Protect the Windows account, database and backup directories with OS permissions; use a separately protected audit service for stronger evidence. Offline restoration remains unavailable through the normal GUI and still requires the existing explicit maintenance workflow.

D60-D adds separate service capabilities: `alerts.acknowledge`, `alerts.assign`, `alerts.investigate`, `alerts.resolve`, `alerts.false_positive`, and `notifications.manage`. Administrators receive all capabilities; security analysts receive alert actions; only administrators manage notification settings. Auditors retain read-only `events.view`, `alerts.view`, and `audit.view`.
