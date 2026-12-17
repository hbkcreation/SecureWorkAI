# Final desktop security review

Scope covers the desktop source, application services, local assets, packaging inputs and tests. No field deployment or independent penetration assessment is implied.

| Area | Finding and treatment |
|---|---|
| Authentication and sessions | Reviewed Argon2id, explicit identity authority, revocation and privilege checks. Invalid interactive events now stop immediately while logout is queued. Polling does not refresh inactivity. |
| Authorization | Disabled inaccessible navigation. Workspace administration requires both grants. Recheck permissions inside write transactions for workspace changes and offline review. Offline status errors deny access. |
| SQL and evidence | Reviewed bound filters, fixed projections, transaction scopes, protected retention, snapshot checks and schema migration. No raw SQL control. Recovery stays offline. |
| Paths and processes | Reject relative or linked executable selections and changed approval digests. Pass a single argument without a shell. Remove SecureWork variables from child environments. Windows still controls child behavior and file replacement races. |
| Model trust | Only the reviewed byte loader calls joblib.load in desktop source. Unknown binary fixtures fail before deserialization. The protected application code and hash list must be trusted. |
| Privacy | Login and SMTP secrets are excluded from release material. Local SQLite, logs, pseudonyms, notes, IP metadata and backups still require access controls. Never put sensitive content into investigation notes. |
| Resource limits | Packet, metadata and alert queues are bounded. Key eviction and invalid timestamps are visible. Rule callbacks perform queue submission. Model evaluation and executable hashing use workers. |
| Availability | A busy disk or password verification can delay synchronous entry checks. Packet backlog may be abandoned when capture stops. Recorded counters do not guarantee lossless capture. A stuck external provider can delay shutdown. |

Additional limitations include editable local audit records, no OS-level sandbox, driver-dependent device detection, no qualified live classifier, unavailable selected-storage export and no proof of SMTP receipt. D60 recovery, device and audit limits still apply. No production schema or account source was changed.
