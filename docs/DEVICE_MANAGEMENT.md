# D60-C Device Management, Policies, and Network Metadata

## Implemented scope

Schema v3 adds device inventory, hashed identifier mappings, policy decisions, device activity, monitoring sessions, and network flow summaries. `DeviceManagementService` and `NetworkMetadataStore` expose these operations through identity permission checks. Registration, status changes, policy decisions, policy changes, and monitoring lifecycle records write audit rows. The service does not treat a MAC address, PNP identifier, interface GUID, or friendly name as an unforgeable identity.

The dashboard records the currently observed approved USB Wi-Fi adapter when the signed-in account can register devices, displays device counts and recent device activity, and shows recent persisted flow and monitoring-session metadata. Legacy account sessions have no identity session and cannot read or mutate this protected inventory.

## ER diagram

```mermaid
erDiagram
    USERS o|--o{ DEVICES : registers
    DEVICES ||--o{ DEVICE_IDENTIFIERS : identified_by_hash
    DEVICES ||--o{ DEVICE_ACTIVITY : records
    DEVICES o|--o{ DEVICE_POLICY_DECISIONS : receives
    DEVICE_POLICIES o|--o{ DEVICE_POLICY_DECISIONS : evaluates
    DEVICES o|--o{ MONITORING_SESSIONS : monitored_in
    MONITORING_SESSIONS ||--o{ NETWORK_FLOWS : summarizes
    SECURITY_EVENTS o|--o{ NETWORK_FLOWS : optionally_links
```

## Identifier model and limitations

The API accepts Windows PNP IDs, interface GUIDs, MAC addresses, or application-defined IDs. It stores only a domain-separated SHA-256 digest with the identifier kind. Raw identifiers are not included in database rows or audit details. Stable identifiers can still be observed or spoofed by a local attacker; the hash provides data minimization, not authenticity. Device display name is optional and can contain identifying information.

The current integration inventories the USB Wi-Fi adapter returned by the existing read-only checker. It does not enumerate removable disks or implement Windows device blocking. USB approval continues to use the current configured device policy and adapter verification logic.

## Device lifecycle

`register_device` deduplicates by any supplied identifier hash, updates `last_seen_at_utc`, and records first-seen and registration activity for new rows. Conflicting identifiers that resolve to different records are rejected. Connection state is separately recorded with connection/disconnection activity. Device history and listings use parameterized filters and bounded pagination (1..500 rows).

Trust (`untrusted`/`trusted`), restriction (`unrestricted`/`restricted`/`blocked`), and connection (`connected`/`disconnected`/`unknown`) are separate fields. Trust/restriction changes require `devices.status.manage`, are audited, and are application records. They do not change Windows policy.

## Privacy and retention

Network endpoints, ports, protocol, byte/packet counts, duration, and timestamps can reveal user activity even without payload. Avoid collecting unnecessary device labels and restrict access to database/backup files using Windows ACLs. The service provides an administrator-authorized `retention_preview` with default ages of 90 days for device activity, 30 days for flow metadata, 90 days for sessions, and 180 days for policy decisions. It reports eligible counts only. It does not delete data or automatically apply retention.

The existing protected backup/recovery workflow still applies to schema v3. Selected-storage export remains disabled.
