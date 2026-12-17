# Network Database Integration

## Collection path

Scapy runs with packet storage disabled (`store=False`). `NetworkMonitor` extracts IPv4 and TCP/UDP/ICMP packet metadata and passes `PacketRecord` into the existing packet pipeline. `LiveFlowAggregator` emits completed bidirectional flow metadata to the dashboard callback. The database writer receives only the completed summary: flow ID, endpoint IPs and optional ports, protocol, packet and byte counts, and UTC first/last-seen plus duration. Packet payloads and intercepted application content are never passed to the database writer.

A monitoring session is created before capture begins and is marked failed if capture startup fails. On stop, the capture thread is joined, active flows are finalized, the flow queue is drained, and the session receives end time, status, packet/flow/drop counters, and safe error type. The dashboard shows session state and recent persisted flows/sessions. Network metadata reads require `network_metadata.view`; start/stop lifecycle requires `network.capture.manage`.

## Storage and performance

`NetworkMetadataStore` uses a configurable bounded in-memory queue (default 5,000 records), batch size (default 100), and flush interval (default 250 ms). `LiveFlowAggregator` also caps active flow keys at 100,000 by default; on capacity pressure it finalizes the oldest flow with reason `capacity_eviction` so the summary remains observable. The writer thread groups queued summaries and inserts them transactionally with short-lived connections. Queue overflow, invalid records, and batch write failures increment an observable dropped-flow count. Database write failures set a persistent per-session in-memory error state, log a diagnostic, and mark the session failed when the database becomes writable again. The GUI thread does not perform continuous flow writes. Reads and summary refreshes run on Qt workers.

SQLite uses the existing same-process per-file lock, foreign keys, and five-second busy timeout. The writer is joined during monitoring shutdown; it has no unbounded backlog. The capture and rule-based IDS pipeline continue to run if metadata storage fails, while dashboard status exposes the storage degradation and drop count.

## Schema and validation

Schema v3 adds `monitoring_sessions` and `network_flows`; indexes support session/time, endpoint/time, and protocol/time queries. Service validation canonicalizes IP addresses, bounds ports to 0..65535, rejects invalid protocols, non-finite or reversed times, and rejects nonpositive packet counts/negative bytes. Pagination is limited to 500 rows. The optional `event_id` foreign key is available, but the current callback does not assert a relationship and leaves it NULL.

## Privacy and IDS boundary

Endpoint IPs and timing/volume metadata may be sensitive. There are no payload or application-content columns. Metadata retention is preview-only (default 30 days for flows); records are not automatically deleted. Database backups remain local and selected-storage export remains blocked.

The IDS model still receives the existing `CompletedFlow` path and remains subject to the 42-feature compatibility gate. D60-C does not enable live model inference, infer absent features, or change model artifacts/datasets.

## Known limitations

Capture currently parses IPv4; it does not claim IPv6 support. Network flows are application-observed summaries, not authoritative network-device records. If SQLite fails, metadata persistence is degraded; the error and drops are visible, but flows are not retried after a process exits. No raw packets are kept to enable later reconstruction.
