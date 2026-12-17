# Security Event Management

Schema v4 extends the existing `security_events` table. It preserves existing integer IDs and the original packet/flow metadata contract, and adds a globally unique `event_uid`, category, source, optional rule identifier, method, device/session/flow links. Existing rows receive a `legacy-<id>` UID and legacy provenance. New writes never include packet payloads.

`SecurityOperationsService.search_events` enforces `events.view`, validates bounded pagination (1–500), parameterizes date/severity/category/text filters, and returns newest first. `event_statistics` returns counts from stored records. Severity names are sourced from the detector; confidence is range-checked when an IDS event is persisted. Evidence rows have no ordinary update/delete API. Investigation notes live in their own table.

Qualified ML IDS inference uses the existing compatibility assessment and exact 42-feature model contract. Only after that gate produces a prediction does the existing IDS service save an event through `save_detection_event`; the persisted method is `ml_qualified`. Database failures are logged by the IDS service. The existing PORT_SCAN, SYN_FLOOD, and HIGH_RATE rule detections are persisted as rule alerts through a background worker. Records contain actual rule IDs and observed endpoints/descriptions without inventing unavailable flow measurements. The separate experimental dashboard ML path is not treated as qualified evidence.

No raw payloads, session tokens, SMTP secrets, or model artifacts are stored in event metadata. Endpoint and timing information remains sensitive local data.

