# SecureWork AI desktop project report

The objective is to make device observations and intrusion leads reviewable in a local BYOD workspace, with access controls, an evidence trail and recoverable storage. The system combines CPython 3.14, PySide6, SQLite, Argon2id, Scapy, psutil and an optional offline scikit-learn pipeline.

## Architecture and authority

```mermaid
flowchart LR
  Login --> Authority{Identity source}
  Authority -->|Legacy| Limited[Transition access]
  Authority -->|Database| Hash[Argon2id verification]
  Hash --> Session[Random session and stored digest]
  Session --> Check[Current role and session checks]
  Check --> GUI[Dashboard and console]
  GUI --> Services[Authorized service operations]
  Services --> Manager[SQLite connections and transactions]
  Manager --> DB[(Local schema 5)]
  Session --> End[Revocation, expiry or logout]
```

The application entry point coordinates the desktop lock, login, session timer, dashboard and scheduler. The database panel runs a job at a time through a Qt worker pool. Identity, device management, monitoring and security operations use the shared manager. See the [complete ER diagram and table definitions](../DATABASE_DOCUMENTATION.md) and [role matrix](DATABASE_AUTHENTICATION_RBAC.md).

## Observation and incident data flow

```mermaid
flowchart TD
  Adapter[Observed adapter] --> Policy[Approval and application policy]
  Policy --> Inventory[Hashed identifiers and decision history]
  Policy -->|Approved and authorized| Capture[Opt-in Scapy capture]
  Capture --> Metadata[Packet metadata queue]
  Metadata --> Flows[Flow batches and monitoring history]
  Metadata --> Rules[Rule engine]
  Rules --> Writer[Bounded rule writer]
  Writer --> Alerts[Persisted alert evidence]
  Alerts --> SMTP[Optional SMTP request and attempt history]
  Alerts --> Case[Assignment and acknowledgment]
  Case --> Notes[Investigation and notes]
  Notes --> Terminal[Resolved or false positive with reason]
  Flows --> Gate{42 compatible features}
  Gate -->|Current live data incomplete| Stop[No live inference]
  Offline[Authorized offline dataset] --> Model[Trusted offline pipeline]
```

Rule detections keep rule, severity, time, description and endpoints. Model evidence and metadata events are separate. The console links events, status history, responders, notes and notification attempts. Device policies do not change Windows hardware state. No packet bodies enter persistence.

## Administration and recovery

```mermaid
flowchart LR
  Manual[Administrator or enabled schedule] --> Copy[SQLite snapshot]
  Copy --> Verify[Manifest, hash, integrity and schema]
  Verify --> Ready[Recovery readiness]
  Ready --> Lock[Close desktop and authenticate offline]
  Lock --> Safety[Verified safety snapshot]
  Safety --> Stage[Stage and validate]
  Stage --> Replace[Replace and recheck]
  Replace --> Signin[Fresh sign-in and schedules off]
  Policy[Age settings] --> Preview[Preview eligible rows and files]
  Preview --> Confirm[Confirmation or explicit opt-in]
  Confirm --> Clean[Revalidate and delete rows transactionally]
  Clean --> Files[Separate verified file cleanup]
  Files --> History[Maintenance history]
```

[Verification](FINAL_REGRESSION_REPORT.md) covers migration, incident handling, synthetic restoration and negative security cases. [Performance](PERFORMANCE_TEST_REPORT.md) reports one small local run. Future priorities include longer soak tests, externally protected audit, recovery exercises on different disks, provider-specific receipt tracking and independent assessment of any proposed live feature mapping. Windows device enforcement would require a separate design and authorization.
