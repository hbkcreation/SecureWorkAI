# Desktop security boundaries

- Windows account, local permissions and trusted application code are the security perimeter. Local administrators can edit SQLite, manifests, audit, scripts and configuration. Restrict directories and encrypt the volume. There is no separate append-only audit service or encrypted SQLite layer.
- Inventory trust and device policy are application decisions. No Windows hardware blocking is implemented. Capture depends on permissions and compatible adapters. Flow addresses, device pseudonyms, audit data and alert notes can be personal data. Avoid secrets in notes.
- Rule detection and qualified offline analysis are separate. The live 42-feature contract remains unsatisfied. Synthetic live analysis is disabled. No accuracy or coverage guarantee. Never load untrusted serialized models.
- Selected-storage export remains blocked. Backups are local and contain hashes. A hash comparison alone cannot authenticate a compromised manifest. Preserve independent access-controlled recovery copies.
- Scheduler availability depends on a running desktop after database login. File deletion cannot share SQLite rollback. External writers do not honor the desktop lock automatically.
- A persisted rule alert can have SMTP history. Acceptance is not proof of receipt. Other messages and manual alerts have no general delivery queue. Retries are not a durable resend service. No actual SMTP provider was tested.
- A bounded queue can drop records. A worker can wait on SQLite or SMTP timeouts. Session checks cannot undo already committed or in-flight work. Legacy login is transitional and has no administration rights.
- Tests cover defined scenarios. Physical adapters, all Windows privilege combinations, full-disk/power loss and an independent penetration assessment remain outside this verification.
