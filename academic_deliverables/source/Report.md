SecureWork AI
AI-Powered Secure BYOD Workspace and Intrusion Detection System
Academic project report
Student name    [Student name]
Roll number    [Roll number]
College    [College name]
Department    [Department]
Project guide    [Guide name]
Academic year    [Academic year]
Windows desktop edition    1.0.66
---
Certificate template
[College name]
[Department]
This is to certify that [Student name], roll number [Roll number], submitted the project titled “SecureWork AI — AI-Powered Secure BYOD Workspace and Intrusion Detection System” for [Degree / course] during [Academic year].
The undersigned may confirm the student’s contribution, supervision and compliance with institutional requirements after reviewing the submitted work and demonstration.
Project guide    [Guide name and signature]
Head of department    [Name and signature]
External examiner    [Name and signature]
Place    [Place]                         Date    [Date]
#Completion instructions
Complete this page after institutional review. An unsigned template carries no certification.
---
Declaration template
I, [Student name], roll number [Roll number], submit this project for [Degree / course] at [College name]. My contribution comprises [Describe the parts personally implemented, tested and reviewed].
I acknowledge the following prior code, datasets, software libraries, collaborators and automated assistance used in preparing this submission.
[Record the origin of the baseline application, inherited models, tools used and the work completed personally. Follow institutional disclosure requirements.]
I have reviewed the evidence for each reported result and accept responsibility for distinguishing tested behavior from future work.
Signature    [Student signature]                   Date    [Date]
#Acknowledgement
I acknowledge the UNSW-NB15 dataset authors and the maintainers of the Python, Qt, SQLite and scientific computing projects used here. Their published material makes it possible to examine model inputs, reproduce measurements and identify deployment limits. [Add verified acknowledgements for the guide, department and contributors.]
---
Abstract
A personal computer used for work presents a difficult question. How can a desktop application make local activity reviewable without collecting the contents of personal communications? This project evaluates a Windows prototype that records device observations and flow metadata, restricts launches through its own workspace and preserves the history of intrusion alerts.
A SQLite database joins access control, monitoring, investigation and recovery. Three rules can produce alerts without a machine learning model. An independent offline path verifies local model bytes and evaluates a saved Random Forest on the official UNSW-NB15 test partition. It achieved 89.94% accuracy and 97.63% attack recall. Of 37,000 normal records, 7,205 raised false alarms. Feature overlap with training and differences between exporters constrain interpretation.
Only two of the 42 required feature definitions have equivalent live mappings. The desktop therefore keeps live model inference disabled. Automated Windows tests passed 316 cases and skipped one privilege-dependent case. Isolated installation and recovery tests support classroom evaluation. They leave endpoint enforcement and field effectiveness open for subsequent study.
#Keywords
BYOD, intrusion detection, network metadata, role-based access, SQLite, Random Forest, feature compatibility.
---
Table of contents
@contents
---
1  Introduction
Bring your own device (BYOD) allows an individual to use personal hardware for organizational work. The user retains control of the endpoint, while the organization may need to understand which application or network observation led to an alert. A useful prototype must define who can collect that information and how an operator can review it.
#Problem statement
An administrator who sees a suspicious connection needs the time, direction, rule, relevant device and subsequent actions. A disconnected collection of local settings, packet counters and model scores makes that reconstruction difficult. Capturing more content also increases privacy risk. The project instead asks which decisions the existing metadata can support.
#Project objectives
The first objective is to connect a revocable identity to administrative actions. The second is to demonstrate rule detection and incident review from metadata with bounded memory. The third is to measure a preserved model against its own feature contract before considering live use. The last objective is to back up and recover evidence without modifying the original installation.
#Scope
The work concerns one Windows desktop, one private SQLite file and optional local assets. The separate server experiment falls outside the delivered system. The evaluation uses synthetic activity and published offline records. It makes no claim of field testing on employee devices.
---
2  Existing and proposed systems
#Existing system
The D60 baseline already provided database identity, policy records, monitoring sessions and administration. A standard workspace user could alter the application list. Startup depended on a local Python installation. A disabled model control did not explain the difference between a missing model and an incompatible input contract.
#Proposed system and implementation
The revised desktop exposes a permission-aware sidebar and a database snapshot. A launcher approval covers a particular executable version. The capture worker checks the registered adapter before starting. Offline model evaluation appears on the Detection page. Analysts can reproduce an evaluation without mixing its results with alerts about live systems.
#How to judge the change
A standard user must fail to approve software even if the user edits a local list. A changed executable must need fresh approval. An incomplete model record must produce no prediction. Recovery must restore a deliberately removed record and invalidate restored sessions. These conditions connect the design to observable outcomes.
@03_Context
---
3  Literature review
#Endpoint and monitoring policy
Souppaya and Scarfone [1] treat BYOD security as an organizational problem involving endpoint trust and remote access policy. The present design confines its enforcement claims to application entry points. It requires separate Windows administration for hardware control. The NIST IDPS guide [2] provides a basis for separating monitoring, detection and response. Here, a rule match generates a lead that an analyst can classify and annotate.
#Learning from network flows
Breiman [3] describes Random Forests as collections of decision trees whose diversity contributes to ensemble behavior. The current classifier consumes records produced by an earlier preprocessing pipeline. Moustafa and Slay [4] describe the UNSW-NB15 dataset. Its flow measurements and derived features motivate a comparison of exporter semantics before deployment. Equivalent labels alone cannot establish equivalent observations.
#Authentication and storage
RFC 9106 [5] describes the memory-hard Argon2 family. The application uses Argon2id for passwords and a separate digest for high-entropy session tokens. SQLite foreign-key documentation [6] informs the connection and retention design. Referential checks have to apply to each connection, including maintenance jobs.
#Research question
Can the same endpoint support immediate rules and an independently auditable offline classifier? The test design measures the two paths separately, then checks that missing features prevent their accidental combination.
---
4  Requirements
#Functional requirements
A clean installation must provision its own administrator. Each account must receive only its assigned access. Administrators must be able to revoke sessions, review adapter identity and configure backups. Analysts must be able to examine metadata, assign alerts, record findings and close an investigation with a reason. An auditor needs read access without operational controls.
#Nonfunctional requirements
Sensitive changes must be attributable. Queues must have finite capacity and surface losses. Shutdown must release database handles before offline replacement. User interfaces must preserve keyboard access and distinguish empty results from unavailable data. Inputs to a local serialized model must be verified before loading. New destructive schedules must start disabled.
#Hardware requirements
The measured host had 16 logical AMD64 processors and 15.8 GiB usable RAM. These are test conditions. No minimum RAM or throughput guarantee was established. Reserve writable local space for staging, multiple backups and a safety copy. Live observation additionally needs an authorized compatible USB Wi-Fi adapter.
#Software requirements
The verified host used Windows 11 x64 and CPython 3.14.4. Dependencies include PySide6 6.12, Scapy 2.8, SQLite, Argon2, pandas, NumPy, joblib and scikit-learn 1.9.1. The binary ships a private runtime. Npcap is optional for real capture. Installation and local policy remain separate from the desktop application.
---
5  System architecture
The desktop connects the login form to a session controller. Each role-aware action reaches a service that can reject a stale session independently of the visible control. The database panel serializes user jobs. Separate workers process flow metadata and rule persistence. Offline evaluation has its own entry point and writes a summary to the audit trail.
@01_Architecture
---
6  Module descriptions
#User-facing modules
The dashboard groups Overview, Network, Detection, Apps, Websites, Alerts, System and Database. The database console offers 21 views covering 14 areas. Overview, Health and Maintenance log report operational status. Users, Authentication, Sessions and Roles expose identity administration. Device and policy views preserve inventory and decisions.
#Investigation modules
Monitoring and Flows connect a capture session to endpoint metadata. Events and Alerts preserve observations and cases. Responders and Alert history connect assignments, decisions and notes. Notifications records attempts for correlated rule alerts. Audit lets a reviewer search by actor, action or outcome.
#Maintenance and worker ownership
An administration service creates verified snapshots and retention previews. The scheduler starts after database sign-in. The dashboard owns the packet pipeline and rule writer. Logout closes the workspace and revokes the session. Final application shutdown also closes the scheduler. The recovery command acquires the same desktop lock before replacing files.
@10_Components
---
7  Database design
Schema 5 has 26 application tables and 35 declared foreign keys. A primary key identifies a row. The role and permission bridges represent many-to-many relationships without repeating a permission list in each user. Separating alert assignments and notes allows several actions to refer to the same evidence.
#Normalization and deliberate duplication
A role description depends on the role identifier. User membership is represented separately. Alert status history keeps time-ordered changes while the current alert row also stores a status for filtering. This deliberate duplication requires related updates in one transaction. A complete formal normal-form proof would require documented functional dependencies for every field.
#Evidence and optional links
A rule alert can exist without a model event. This matters when live inference is disabled. The rule identifier and genuine endpoints are stored without invented model features. Optional links permit unavailable historical context. Retention first considers eligible child records and preserves references needed for open investigations.
#Database dictionary
The diagrams folder contains a zoomable ER drawing with column types and key markings, a relationship view with child-to-parent arrows and Schema.md with the exact SQL definitions. SQLite internal objects are excluded. The migration ledger holds versions 1 to 5. An unknown future schema stops initialization.
---
8  Authentication and RBAC
Database authentication selects one authority and verifies an Argon2id hash. Five consecutive failed attempts trigger a ten-minute lockout by default. The desktop keeps the random bearer token in memory and stores its SHA-256 digest. User ID, normalized identity, active status and session version bind the token to its principal.
#Four roles and 29 permissions
Administrators manage accounts and policy. Analysts investigate alerts and may run permitted monitoring. Auditors inspect records. Standard users can launch current approvals without approving new versions. Sensitive operations may require a recent password check. Changing a role revokes the affected user’s sessions.
#Session lifecycle
The inactivity limit is 30 minutes and the absolute limit is 12 hours. Interactive events update activity. Background checks leave the idle deadline unchanged. If validation fails, the event is consumed and the desktop returns to login. The application rechecks access before writing an offline result.
@13_Session
---
9  BYOD workspace architecture
A permitted administrator chooses a discovered executable and confirms approval. The service checks an absolute local path, rejects traversal and linked components, and computes a SHA-256 digest. It records the digest against a path key and writes the approved list by replacement. A launch needs both the local list and a matching approval record.
#Process lifecycle
The launcher passes the executable as a single argument with shell execution disabled. It strips SecureWork environment variables. A workspace session tracks up to 32 direct children. It checks completed processes on later launches and at shutdown. It detaches active programs on logout to preserve unsaved work.
#Trust boundary
The implementation cannot prevent a Windows user from opening other software. An administrator who controls the files can replace the policy and audit evidence. File changes after validation and application dependencies remain concerns. Use administrator-controlled paths and independent endpoint policy.
@15_Workspace
---
10  Device security
Windows adapter observations can include a PnP identifier, interface GUID and MAC address. The inventory hashes normalized values with a type-specific context. Matching identifiers associate observations with an existing device. Conflicting matches require review. Identifiers can change and can be imitated.
#Capture decision
A fresh approved interface, connected status, trusted inventory record, unrestricted state and an allowing policy must agree. A testing override prevents authenticated desktop capture. A policy match uses priority, then a restrictive tie break. A new unknown adapter remains restricted. Confirming removal prevents later starts. These checks do not disable Windows hardware.
@screenshots/devices
---
11  Network monitoring
Scapy supplies metadata records only after an authorized operator chooses an adapter. The packet callback submits observations to a bounded queue. The processing worker updates protocol counts, tracks observed bidirectional flows and feeds the rule engine. It records drops under load instead of retaining unlimited backlog.
#Flow quantities
For a positive observed duration, the candidate packet rate is packet count divided by duration. Directional load is eight times captured bytes divided by duration. A directional mean uses that direction’s packet count. If a denominator is zero, the candidate is omitted. Observation boundaries and byte definitions may differ from an offline exporter.
#Privacy
Addresses and timestamps can identify activity even when bodies are absent. Limit readers and retention. The design does not inspect message contents, passwords or payload data. Selected-storage export remains disconnected from live capture.
@16_Monitoring
---
12  Rule-based intrusion detection
The default rules examine a ten-second window. One source reaching 20 distinct TCP destination ports on a host can produce a port-scan lead. One hundred bare SYN observations can trigger a critical signal. Two thousand packets from one source can produce a rate alert. Thresholds are heuristics. Legitimate activity may cross them.
#Algorithm and resource cost
For each usable timestamp, expire old entries, update the source or endpoint pair and compare the window count with its threshold. A port table retains the most recent distinct ports. Cooldown suppresses the same rule and endpoint pair for 30 seconds. Key maps have a default limit of 4,096. Periodic pruning scans tracked keys. Bounded state makes evictions possible, so an alert count is not a complete traffic history.
#Storage and delivery
A bounded writer accepts up to 1,024 pending rule detections. It validates rule metadata, preserves evidence and links available delivery history. One dashboard incident can be grouped visually while its persisted evidence remains individually reviewable. The UI reports processing losses and timestamp rejections.
@06_DFD_2
---
13  Machine learning methodology
The original training pipeline used 175,341 UNSW-NB15 training rows, including 56,000 normal and 119,341 attack examples. It removes identifiers, the attack category and target label from predictors. It fits median imputation for numeric values and most-frequent imputation plus one-hot encoding for protocol, service and state. Unknown categories are ignored by that encoder.
#Classifier
The saved binary classifier uses 100 Random Forest trees, a maximum depth of 24, a minimum leaf size of two and balanced subsample weights. The test partition did not train this preserved pipeline. Earlier experiments reused it, so reported results cannot substitute for a new independent field evaluation.
#Second experiment
A separate 80-tree model consumes 12 synthetic inputs. Repeating seed 42 reproduces a stratified 15,000/5,000 split. These four profile classes provide a controlled software exercise. The tests do not establish that comparable classes are separable on real devices.
@17_Training
---
14  Feature compatibility analysis
The model expects 42 ordered columns. Parsing the training CSV gives 28 integers, 11 floating values and three strings. Two mappings have equivalent definitions in the reviewed live extractor. One is the transport protocol. The other compares endpoint addresses and ports when both ports are known.
#Why the gate stays closed
Twenty-four fields have related measurements with different or unresolved semantics. Sixteen more lack a qualified mapping. Training-time source orientation, packet sizing, service identification and connection history affect those definitions. A similarly named live metric does not prove equality. Filling a missing value with zero would convert lack of observation into an invented measurement.
#Alternative model
The synthetic profiles lack representative field labels. A candidate would require authorized labeled observations from the same extractor, time or host separation and an independent error target. The testing folder contains the complete 42-row matrix, including units, observation windows and unresolved validation requirements.
@19_Compatibility
---
15  Security events and alerts
The alert service separates the initial evidence from the investigator’s decisions. An eligible responder can receive an assignment, acknowledge a case and add notes. Resolution and false-positive classification require a reason. History preserves prior status and assignment information. Sensitive details do not belong in free-text notes.
#What an email result means
The notification service records attempts for linked rule alerts. A provider accepting an SMTP message cannot prove a user received or read it. The tests inject a sender and verify the recorded transition. No external email service was contacted.
@screenshots/alerts
---
16  Backup, recovery and retention
#Backup and recovery
The SQLite backup API writes a staged local copy. The manager checks the schema, integrity and checksum before publishing metadata. Operators can verify a copy through the GUI. Restoration requires closing clients, acquiring the offline lock, recent authentication, a verified safety backup and validation of a staged replacement. Recovery revokes restored sessions and disables schedules.
#Data retention
An administrator selects ages by record class. A preview simulates child-first deletion under rollback and returns eligible counts. Reauthentication and a matching preview precede the database transaction. Open alert evidence and protected recovery copies remain ineligible. Filesystem deletions follow separately and can partially complete.
#Trade-offs
Both schedules begin disabled. An application scheduler cannot execute when the desktop is closed. Local snapshots share host and disk risks. Verify an independently protected copy before a real upgrade. A recovered older approval may require renewed review.
@screenshots/backups
---
17  Implementation details and algorithms
#Application structure
app/main.py owns Qt lifetime. app/database/manager.py owns SQLite connection settings, migrations and snapshots. The console maps permitted views to fixed projections and parameterized filters. WorkspaceSession and the device service mediate local policy. The ML loader verifies in-memory bytes before joblib deserialization.
#Algorithm A  Launch decision
Read the current session and evaluate the workspace grant. For a configuration change require the user-administration grant as well. Resolve a local executable, compute its digest and read the latest relevant approval. If file, list and approval agree, submit a single executable with shell execution disabled and record the process. Otherwise reject the action.
#Algorithm B  Model evaluation
Match each artifact to an approved digest. Verify input order, classes, types and valid numerical values. Predict held-out rows and compare them to recorded labels. Look up probability by the fitted class index. Recheck access before saving an aggregate. The offline path never calls the live alert writer.
#Algorithm C  Cleanup
Compute a candidate set under a savepoint, preserve dependent evidence and roll back. After confirmation, recompute against the current state. Abort on changed candidates, failed authentication or foreign-key violations. Only then commit the database portion and verify any separate file operations.
---
18  Testing methodology
The experiments use an existing Python environment and disposable application directories with synthetic Argon2id accounts. The Qt offscreen platform exercises actual widgets. Mocked adapter enumeration, process creation and SMTP allow deterministic tests without touching the user’s network or email account. Separate tests exercise real local process creation and filesystem operations.
#Integration sequence
A new administrator signs in and the workspace checks an executable. The test runs offline inference on a temporary synthetic model. A user receives an analyst role and a session is revoked. The test registers a device and writes a simulated flow. Two synthetic metadata records cross a lowered test threshold. An analyst investigates the resulting rule alert. A backup, controlled deletion and offline restoration verify the recovery path.
#Release verification
Independent temporary extractions test the source and private-runtime ZIPs. The installer test redirects shortcuts to a disposable folder, checks a repeated installation attempt and removes the unchanged files. These checks use the same Windows host. They do not replace a clean-machine or enterprise deployment trial.
#Evidence
See testing/FINAL_APPLICATION_TEST_REPORT.md for commands and milestone counts. Measurements are individual observations. Repeated regression runs are separate executions of the same tests.
---
19  Test cases and actual results
#Access and state
The desktop journey test found 21 administration views for the authorized session. A standard user could not navigate to Database. The workspace test rejected an unapproved list entry, file replacement and an expired grant. Device tests rejected unknown and disconnected adapters and accepted a reviewed eligible fixture.
#Data and detection
Migration fixtures for inputs 0 through 5 preserved a seeded event and checked integrity and foreign keys. The integration test verified the mock provider result, case resolution, audit action and restoration of a deleted event. A corrupted serialization did not reach the deserializer. Shortened and reordered feature contracts failed closed.
#Results
The D65 verbose run executed 317 tests in 117.165 seconds. The separate warning-enabled run took 114.271 seconds. Both recorded 316 passes, zero failures, zero errors and one skip. Windows denied symlink creation with error 1314. No ResourceWarning appeared. The D66 run repeated the same counts. The final extracted source run took 113.954 seconds with the same outcome.
#What remains uncertain
No physical USB removal during live capture, real email receipt, clean-machine install, power-loss trial or external adversarial assessment was demonstrated. The user’s original database, credentials, assets, recovery material and D60 archive matched their private checksums.
---
20  Model results
Of the 45,332 attacks in the official partition, the classifier detected 44,257 and missed 1,075. Among 37,000 normal rows, it raised 7,205 false alarms. Accuracy was 89.94%, attack precision 86.00%, recall 97.63% and F1 91.45%. The attack probability ranking produced ROC AUC 0.9844. High recall still leaves a substantial review workload.
@graphs/unsw
#Dependence between partitions
Feature hashes identified 8,541 overlapping test rows. For 296 of these the matching training features lacked the test label. Within-split duplicate counts after the first occurrence were 74,301 train and 28,386 test. Accuracy on the 73,791 test rows without a training match was 89.39%. This diagnostic cannot correct for all dependence.
---
21  Interpreting synthetic results
The synthetic classifier recognized all 5,000 held-out generator rows. Its macro precision, recall and F1 each equaled one. No training overlap appeared under the feature-hash comparison. The test deliberately repeats the generator assumptions, so its perfect score is evidence about the fixture and pipeline.
@graphs/profiles
#Why a direct ranking would mislead
The official partition and the synthetic profiles have different labels, prevalence and data-generating processes. The two accuracies therefore answer different questions. A fair comparison would fix the observation contract, target labels and held-out population. No model was promoted to live operation.
---
22  Performance evaluation
The integrated synthetic workflow took 6.164 seconds of wall time and 8.500 seconds of process CPU time. That is 137.9% of one logical processor, including parallel fixture training. Final resident memory was 284.79 MiB. The warm application took 76.49 ms to display login after imports, 638.13 ms for the login handler through dashboard creation and 158.99 ms for logout and shutdown.
#Database and responsiveness
One hundred individual event inserts took 2,188.65 ms and ten alert creations took 284.58 ms. Search took 23.04 ms and the second page took 21.45 ms. A four-worker mix of twenty reads and writes took 373.84 ms. A 500-flow batch including drain took 156.34 ms. A 643,072-byte snapshot took 76.58 ms to create and 60.28 ms to verify.
A database panel loaded in 107.96 ms while the 5 ms timer fired 21 times. This shows the event loop processed callbacks during that job. It does not measure latency under a saturated queue.
#Offline evaluation
One predict call over the 82,332 test rows took 0.575 seconds. A separate end-to-end GUI evaluation took 5.256 seconds including loading and checks. The two timings measure different work. Long-running trials and slower disks remain important future tests.
---
23  Application screenshots
#Sign-in
A temporary installation displays empty credential fields. The account used for the demonstration exists only in a disposable test database. The screenshot contains no password or bearer token.
@screenshots/login
#Capture method
The Qt offscreen renderer captured the actual windows. The harness registered Segoe UI explicitly because the initial headless render could not locate readable glyphs. It injected no physical adapters. The images show the state of the stated synthetic exercise.
---
24  Reading the dashboard
The snapshot shows one active critical alert and a successful integrity check. The zero packet total refers to the idle live session. The stored alert came from a synthetic fixture. A prior database record can exist while the current capture remains stopped.
@screenshots/overview
#Access review
Administrators can refresh the snapshot and investigate records. Standard sessions receive a limited sidebar. A missing local model appears as unavailable while the independent rule service remains available after an authorized capture starts.
---
25  Offline evaluation in the GUI
The Detection screen below comes from a second disposable installation with copies of the reviewed owner assets. The first test record received an Attack prediction with a class probability of 71.79%. The aggregate results refer to the entire official test partition. A probability for one row is distinct from model accuracy.
@screenshots/offline
#Interpretation
The screen also shows the 8,541-row overlap and the disabled live state. These qualifications belong in a demonstration alongside the result. A missing-asset installation cannot perform this particular evaluation until the owner supplies the verified files.
---
26  Advantages and applications
#Operational advantages
The same database connects identities, observations, incidents and maintenance history. An operator can trace a case through a responder’s notes and notification status. Explicit role grants support a practical separation between policy administration, investigation and review. A verified staged restore makes loss and recovery testable on synthetic data.
#Teaching applications
A database laboratory can use the migration and cleanup tests to show referential integrity, transaction rollback and the consequences of retaining child rows. An ML laboratory can measure the effect of duplicates and explain why exporter-specific features matter. A security demonstration can show one rule alert, the permission needed to investigate it and the evidence preserved after closure.
#Where the design fits
The prototype suits controlled local demonstrations and experiments. It has a single-host trust boundary. A distributed organization would require separate identity governance, device policy distribution, protected evidence storage and operational monitoring. These capabilities are outside the verified release.
---
27  Limitations and future enhancements
#Security limitations
A Windows administrator can modify local code, SQLite records and backup manifests. The workspace controls launches through its own UI. It cannot isolate a process or prohibit independent application starts. PnP identifiers can be imitated. Selected-storage export remains unavailable. The unsigned installer has no publisher attestation. Review licensing and organizational requirements before redistribution.
#Future enhancements
A high-priority experiment would collect permitted metadata under a versioned observation contract and label records independently. A time-separated or host-separated test would quantify false positives at the intended prevalence. The decision to enable a new model would need a separate gate. A second priority is externally protected audit storage. Further work should include a clean physical Windows installation, accessibility checks, long-duration queue tests and restoration drills on independent media.
#Conclusion
The project demonstrates a traceable local workflow from authenticated action to incident review and recovery. Offline measurements show both a strong attack recall and a large false-positive burden. The feature comparison identifies a concrete deployment limit. Keeping live inference disabled preserves the distinction between tested behavior and an unverified extension.
---
28  References
[1] M. Souppaya and K. Scarfone. Guide to Enterprise Telework, Remote Access, and Bring Your Own Device (BYOD) Security. NIST SP 800-46 Rev. 2, 2016.
https://csrc.nist.gov/pubs/sp/800/46/r2/final
[2] K. Scarfone and P. Mell. Guide to Intrusion Detection and Prevention Systems (IDPS). NIST SP 800-94, 2007.
https://csrc.nist.gov/pubs/sp/800/94/final
[3] L. Breiman. Random Forests. Machine Learning 45, 5–32, 2001.
https://doi.org/10.1023/A:1010933404324
[4] N. Moustafa and J. Slay. UNSW-NB15, a comprehensive data set for network intrusion detection systems. MilCIS, 2015. Dataset and publication list from UNSW.
https://research.unsw.edu.au/projects/unsw-nb15-dataset
[5] A. Biryukov, D. Dinu, D. Khovratovich and S. Josefsson. Argon2 Memory-Hard Function for Password Hashing and Proof-of-Work Applications. RFC 9106, 2021.
https://www.rfc-editor.org/rfc/rfc9106.html
[6] SQLite project. SQLite Foreign Key Support.
https://www.sqlite.org/foreignkeys.html
#Primary evidence
The accompanying testing folder contains application test and performance reports, the ordered feature matrix and the measured evaluation JSON. The project source and database definitions establish the implementation described in this report.
---
Appendix A  Diagram and data index
#Architecture and actors
Diagrams 01 through 06 show the application, use cases, external actors and three levels of the data flow. Diagrams 07 and 08 show the complete SQLite ER diagram and child-to-parent relationships. Use the SVG files for zooming. The adjacent Schema.md contains column definitions, constraints and indexes.
#Implementation
Diagrams 09 through 13 show classes, components, deployment, authentication messages and session lifecycle. Diagrams 14 through 16 cover inventory, workspace approvals and metadata processing. Diagrams 17 through 21 cover training, offline evaluation, model compatibility, alert transitions and offline recovery. Each drawing includes editable Graphviz DOT source.
#Reproduction
For a fresh, isolated source installation, use the hash-locked Python 3.14 environment described in INSTALLATION_GUIDE.md. Run the integrated desktop test before any real setup. The included demonstration guide explains fixtures and expected results. The tests never require a live attack. The optional owner assets remain external to the source archive.
---
Appendix B  Database and permission evidence
The Roles view connects a role key with each permitted operation. A user may have multiple roles. The effective grant is the union of memberships. The service checks account and session state each time. A stale screen does not provide lasting authorization.
@screenshots/roles
#Example read-only analysis
An investigator with appropriate access can obtain a status distribution through the embedded service. The equivalent SQL is SELECT status, COUNT(*) FROM intrusion_alerts GROUP BY status. The normal application exposes fixed views. It does not expose an unrestricted SQL editor.