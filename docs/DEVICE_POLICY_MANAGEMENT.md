# Device Policy Management

## Policy service

`DeviceManagementService.create_policy` creates or updates a unique policy key for a `default`, exact device ID, or device classification target. A policy records `allow`, `restrict`, or `block`, an integer priority, activation state, timestamps, and the updating user. Updates retain one current row per key; each operation is audited. Deactivation is represented by `active=0`.

The seeded `default_unknown_restrict` rule has target `*` and priority zero. Matching rules are ordered by descending priority. If priorities tie, the result fails toward the restrictive choice: `block`, then `restrict`, then `allow`. Device-specific, classification, and default rules can all match; the same precedence applies across all matches. If there is no matching active rule, an untrusted or restricted device resolves to `restrict`; a trusted/unrestricted device resolves to `allow`.

Every recorded decision has a reason, timestamp, actor where applicable, and enforcement status. The current value is always `application_recorded`.

## Permissions

- `devices.view`: view inventory, history, and policy decisions (administrator, security analyst, auditor).
- `devices.register`: register or update observed devices and connection activity (administrator, security analyst).
- `devices.status.manage`: change trust and restriction labels (administrator).
- `device_policies.manage`: create/update/activate/deactivate policies (administrator).

Every service operation validates the current database session and permission. IdentityService records denied permission requests without session tokens. Legacy authentication has no valid RBAC session and therefore cannot access device operations.

## Enforcement boundary

Policy decisions are stored and displayed by SecureWork AI. The current application does not issue Windows Device Installation restrictions, storage access-control changes, firewall rules, or other OS enforcement. The existing USB Wi-Fi checker still blocks network-monitor startup when it cannot verify an approved adapter, subject to its documented explicit test override. A database policy marked `block` must not be represented as an OS block.

## Safe management notes

Use named policies and inspect `device_policy_decisions` after policy changes. Validate identifiers with multiple independent observations when the local workflow requires confidence; none of the supported identifiers is cryptographic proof. The existing preview-only retention method reports old decision counts; no decision history is deleted automatically.
