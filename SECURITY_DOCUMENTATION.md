# Desktop controls

The desktop uses a single configured identity authority, Argon2id password hashes, rate limiting, expiring revocable sessions, permission checks and recent authentication for sensitive changes. A successful database login creates a random bearer token held in memory. SQLite stores its digest. The user ID, username, active state and session version must match. Role changes revoke sessions. Background permission polling does not extend inactivity. After five consecutive failures the default lockout is ten minutes.

Read the [complete permission matrix](docs/DATABASE_AUTHENTICATION_RBAC.md). Four fixed roles share 29 grants. Analysts can manage alerts, auditors can inspect evidence, and standard users have a limited workspace. Legacy access has no administration token. The console exposes predefined queries with parameterized values. There is no arbitrary SQL or live replacement interface.

Protect local files and any independently retained backups with Windows access controls. The desktop lock coordinates compatible processes. Restore checks schema, integrity and checksum, creates a safety copy and invalidates restored sessions. Retention pins open alert evidence. Report suspicious activity by preserving the local audit history and following the organization's incident procedure.

See the [security review](docs/D60_G_SECURITY_VERIFICATION_REPORT.md) and [remaining risks](docs/SECURITY_LIMITATIONS.md).
