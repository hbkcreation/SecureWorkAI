1  Project fundamentals
#1. What is the central problem?
A personal endpoint mixes work and private activity. The design makes work-related decisions reviewable through local identity and metadata while avoiding capture of communication contents.
#2. What does BYOD mean in this project?
Bring your own device means that the user supplies the Windows computer. Ownership limits the control an application can claim over the host and motivates explicit scope and permissions.
#3. Why is AI in the title if live ML is off?
A real saved classifier evaluates authorized offline records and records a summary. Its measured offline behavior is part of the project. Live alerts come from the independent rules.
#4. What did D60 contribute?
D60 supplied migrations, identity, administration and verified recovery. Later work adds executable approval, improved dashboard state, model checks, bounded rules and packaging.
#5. What is the strongest demonstration claim?
One isolated desktop can authenticate an operator, persist and investigate a rule alert and recover a deleted fixture. This claim has an end-to-end test and a defined data boundary.
---
2  Threat model and privacy
#6. Who is a protected operation designed to resist?
The service checks a normal application user who lacks a grant or whose session has expired. An operating-system administrator can alter the process and requires independent controls.
#7. What sensitive data remains without payloads?
Flow endpoints, timestamps, usernames, pseudonymous device IDs and case notes can reveal activity. Their access, retention and backups need controls.
#8. Does hashing device identifiers anonymize users?
No. A stable digest links observations, and a small set of possible identifiers may be guessed. The project treats the values as pseudonyms.
#9. Why keep selected-storage export unavailable?
A temporary filesystem test cannot establish the authority or continuing identity of a removable destination. The design lacks evidence about removal, leakage and reliable rollback.
#10. What would improve audit integrity?
Send records to independently controlled storage with authenticated transport and verifiable sequence information. A digest beside a local database can be replaced along with that database.
---
3  Python implementation
#11. Why Python for a Windows desktop?
Python connects Qt, Scapy, SQLite and the trained scientific pipeline with little format conversion. Packaging must preserve compatible native extension versions and platform plugins.
#12. Why use dataclasses for observations?
Named typed fields make metadata contracts easy to review. A dataclass alone cannot enforce valid addresses or counts, so the service validates inputs separately.
#13. What is a context manager used for?
It defines resource lifetime around database and file operations. A SQLite transaction context commits or rolls back, while the connection context must also close the handle.
#14. Why distinguish exceptions from empty results?
An unavailable database does not establish that an account has no alerts. Displaying the failure separately prevents an operator interpreting an outage as a healthy zero.
#15. How do you avoid stale queued results?
The session is checked again before sensitive writes and closed panels discard late callbacks. Long operations still need explicit shutdown handling and testing under contention.
---
4  PySide6 and usability
#16. What does the Qt event loop do?
It dispatches input, timer events and queued worker callbacks. Running model evaluation directly inside a click handler would prevent timely processing of those events.
#17. How does a worker update a widget safely?
The worker returns a value or error through a signal. A slot on the GUI thread updates the widget, leaving Qt visual objects on their owning thread.
#18. Why use one active console job?
It keeps a late query from overwriting a newer page and limits concurrent work. The panel displays progress and re-enables controls once the job returns.
#19. Why are zero values sometimes misleading?
Zero observed alerts can describe a stopped capture or an unavailable source. The UI separates stored counts, live counters, disabled inference and failed checks.
#20. How were screenshots obtained?
Qt rendered real login and dashboard widgets using disposable accounts. Segoe UI was registered explicitly for the offscreen platform. No screenshot represents an unapproved live network.
---
5  Relational design
#21. Why SQLite rather than a database server?
The verified deployment is a single Windows application. SQLite provides transactional local storage and a backup API without requiring a separate service. Write concurrency remains limited.
#22. How many application tables exist?
Schema 5 has 26 application tables. The count excludes SQLite internal objects and optional obsolete markers. A fresh database supplied the ER diagram rather than a design sketch.
#23. What is a primary key?
It identifies one row under the table’s key constraints. A user ID remains the stable reference when a display value changes. A bridge may use a composite key.
#24. What is a foreign key?
It constrains a stored reference to a parent row when the value is present. The 35 declared references in this schema link users, incident records, devices and related history.
#25. Why allow an alert without an event ID?
A live rule can produce evidence when no model inference is allowed. Nullable association preserves its provenance without fabricating a model event or prediction.
---
6  Normalization and queries
#26. How is first normal form illustrated?
User memberships are separate rows instead of a string of role names. A displayed list can be aggregated in a query without becoming the authoritative membership store.
#27. What does a partial dependency mean?
An attribute depends on only part of a composite key. Storing a role description in every user-role membership would repeat an attribute determined by the role alone.
#28. What does third normal form address?
It limits dependencies of non-key attributes on other non-key attributes. A separate permissions table lets the description depend on its permission key instead of each assigned role.
#29. Give a read-only aggregate query.
SELECT status, COUNT(*) FROM intrusion_alerts GROUP BY status returns one count per state. A reviewer can sum new, acknowledged and investigation to calculate active cases.
#30. Why avoid arbitrary SQL in the UI?
An unrestricted editor would bypass domain rules and expose sensitive columns. The console restricts projections and allowed filter keys, then binds submitted values as parameters.
---
7  Transactions and ACID
#31. Explain atomicity using retention.
A group of database deletions commits together or rolls back. Snapshot files are separate filesystem objects, so file deletion can partially complete and requires its own outcome record.
#32. What is consistency?
A valid transaction preserves required constraints such as valid references. Application rules also matter because a database foreign key cannot decide whether an investigator finished a case.
#33. How does isolation matter here?
A write transaction serializes critical database changes. A cleanup preview can become stale between display and confirmation, so the service recomputes candidates before committing.
#34. What does durability mean?
A committed transaction should survive a later process failure under the storage guarantees in use. Independent backups are still necessary for disk loss and operator error.
#35. Why use a savepoint for preview?
The service can simulate child-first deletion and count the consequences, then roll back. No rows are intentionally removed by that simulation.
---
8  Authentication
#36. Why use Argon2id?
It combines password hashing with deliberate memory and computation costs. Each password receives a salt. Verification uses the encoded parameters so old accounts can be checked after settings change.
#37. Why is SHA-256 acceptable for a session token?
A session token comes from high-entropy random bytes. Guessing that token is a different problem from guessing a human password, so the password still needs the slower Argon2id function.
#38. Why are login failures generic?
A generic response gives less information about user existence or lockout state. Authorized reviewers can use the authentication history to investigate patterns.
#39. What happens after repeated failures?
The default threshold is five consecutive failures and the temporary lockout is ten minutes. The operator should investigate the cause instead of repeatedly retrying.
#40. Why refuse fallback after activating database identity?
A legacy file could still contain an earlier credential. Falling back after a database failure could undo a password reset or deactivation. The chosen authority therefore fails closed.
---
9  RBAC and sessions
#41. What is the difference between authentication and authorization?
Authentication verifies the account. Authorization decides whether the current actor can perform a particular action, such as changing policy or reading audit history.
#42. How does the role matrix work?
Four seeded roles share 29 grants through bridge tables. A current account can hold several roles. Its permissions are evaluated from the union of assigned memberships.
#43. Why disable navigation and also check services?
Navigation explains which actions are available. Service checks stop an unauthorized request even if the UI is stale or an operation is invoked directly.
#44. What are the two expiry limits?
The defaults are 30 minutes of inactivity and 12 hours absolute lifetime. Background refresh must not keep an otherwise idle session active.
#45. How does revocation affect an existing session?
Logout, disabling an account or changing roles invalidates active credentials. A service checks revocation and the account session version before accepting protected work.
---
10  Workspace security
#46. What is required to approve an executable?
The database actor needs the workspace and user-administration grants. The service validates the local executable path and binds the approval to the content digest.
#47. What if someone edits the application list?
A new JSON entry cannot supply the required matching approval in database history. A privileged local attacker who controls both files is outside this defense.
#48. Why reject relative paths?
The current directory and search path can change which executable a name resolves to. An explicit local path narrows the decision to the selected file.
#49. What does shell=False accomplish?
The launcher supplies an executable directly in an argument list. It avoids shell interpretation. The approved application can still perform actions permitted by Windows.
#50. Why detach processes on logout?
Forcibly terminating a user’s application could lose unsaved work. The workspace records remaining direct processes and stops managing them when its session closes.
---
11  Device policy
#51. How does the system recognize an adapter?
Windows provides identifiers such as a PnP ID and interface GUID. The service normalizes and hashes them, then looks up matching records and rejects conflicting associations.
#52. What happens to an unknown device?
A new unidentified or untrusted observation is restricted by default. An administrator reviews the inventory, local approval and policy before monitoring can start.
#53. How do policy ties work?
A higher priority wins. When priorities match, the restrictive decision comes first. A stable identifier resolves remaining equal cases.
#54. Does a trust mark enable monitoring on its own?
No. The adapter must be connected, approved and unrestricted. The service checks current policy and requires the network capture permission.
#55. Can the application disable a USB device?
No. It controls its own monitoring behavior. Organization-managed device controls would require separate Windows configuration, testing and approval.
---
12  Scapy and protocols
#56. What does Scapy contribute?
Scapy provides packet capture support for an explicitly chosen interface. The application converts observations into metadata records and avoids saving message content.
#57. Why is Npcap optional for evaluation?
The Windows capture path can need a driver. Database administration, offline prediction and synthetic PacketRecord tests do not require capturing traffic, so the driver is excluded.
#58. How do TCP and UDP affect interpretation?
TCP provides flags and a handshake that can support connection timing. UDP lacks that handshake. A TCP timing field cannot simply be inferred for a UDP observation.
#59. What is the role of an IP address and port?
The address identifies a network endpoint and the port identifies a transport endpoint where present. A port number alone does not establish the application service.
#60. What happens if the adapter is removed?
A recorded disconnect prevents a later authorized start. The behavior of an existing physical capture during removal depends on the driver and remains a separate field test.
---
13  Flow extraction
#61. What is a flow?
It groups related packet observations over time using endpoint and protocol information. A bidirectional view maintains per-direction counters while keeping one conversation together.
#62. How is observed duration measured?
Subtract the earliest observed timestamp from the latest. If collection starts halfway through a connection, this duration describes only the observation window.
#63. Why omit rate at zero duration?
Dividing a count by zero is undefined. Substituting zero would assert a measured rate and could make an incomplete record appear usable.
#64. How is directional load estimated?
Multiply the observed byte count for one direction by eight and divide by positive duration. Whether that matches the training exporter depends on its byte accounting and boundaries.
#65. Why batch flow writes?
A transaction per packet would amplify disk overhead. A bounded queue groups metadata writes. Under overload records can drop, so the UI shows loss counters.
---
14  Rule-based detection
#66. Which rules are available?
The engine watches distinct TCP destination ports, bare SYN observations and high source packet rate. Each produces a lead for review without requiring a trained classifier.
#67. What are the default thresholds?
The ten-second window uses 20 distinct ports, 100 SYN observations without ACK or 2,000 packets from a source. These are configurable heuristic settings.
#68. Why maintain a cooldown?
A continuing condition can cross a threshold repeatedly. A 30-second rule and endpoint cooldown reduces duplicate leads while leaving later incidents possible.
#69. What does eviction cost?
An evicted key loses part of its observation history. This can hide a threshold crossing or remove a cooldown early. Explicit counters help interpret the results.
#70. How do you test detection without network attacks?
Construct metadata records in memory using documentation addresses and a lower fixture threshold. Feed them directly to the engine and check a persisted alert and mocked delivery.
---
15  Machine learning
#71. What is a Random Forest?
It combines many decision trees trained with randomized choices. Aggregating their outputs can reduce variation from an individual tree. It cannot repair mislabeled or incompatible inputs.
#72. Why fit preprocessing only on training data?
Estimating categories or numeric statistics from held-out examples leaks information. The saved pipeline applies the preprocessing fitted during the original training phase.
#73. What is one-hot encoding?
It represents categorical values as indicator columns. An unseen category is handled by the configured encoder. That behavior does not create a service label that capture never observed.
#74. Why exclude id and attack_cat?
An identifier can reflect ordering or collection artifacts. The attack category directly conveys target-related information. Including either could inflate apparent generalization.
#75. What exactly is stored in the two artifacts?
The UNSW file holds preprocessing and a fitted binary classifier. The synthetic bundle holds a separate classifier with its 12 feature names and fitted classes. Their input contracts differ.
---
16  Evaluation design
#76. How large are the official partitions?
The training partition contains 175,341 rows and the test partition 82,332. The test split contains 37,000 normal and 45,332 attack records.
#77. Was the official test set fully independent?
No. Feature hashes matched 8,541 test rows to training features. Earlier experiments also reused this partition. Report it as a benchmark with known limitations.
#78. How did you check label conflict?
For each matching feature hash, check whether its test label appears among training labels associated with that hash. The calculation identified 296 conflicting rows.
#79. How did accuracy change without matched rows?
The diagnostic subset contained 73,791 previously unmatched rows. Accuracy was about 89.39% compared with 89.94% overall. Filtering does not remove every possible dependency.
#80. How should a future experiment split data?
Separate related hosts, sessions or time intervals before fitting transformations. Reserve a final untouched set and define acceptance criteria before examining its results.
---
17  Classification metrics
#81. How do you read the confusion matrix?
Rows are actual classes and columns predicted classes. The binary test produced 29,795 true negatives, 7,205 false positives, 1,075 false negatives and 44,257 true positives.
#82. How is accuracy calculated?
Divide correct predictions by all rows. Here 74,052 correct decisions divided by 82,332 gives 89.94%. This average conceals the difference between error types.
#83. How do precision and recall differ?
Precision divides 44,257 by all predicted attacks and gives 86.00%. Recall divides it by 45,332 actual attacks and gives 97.63%. The denominators answer different questions.
#84. Why use F1?
F1 is the harmonic mean of precision and recall. The measured 91.45% value summarizes attack classification but omits true negatives and cannot set the operational alert budget.
#85. What are FPR and FNR?
The false-positive rate divides 7,205 by 37,000 normal rows. The false-negative rate divides 1,075 by 45,332 attacks. These give 19.47% and 2.37% respectively.
---
18  Difficult model questions
#86. Can a high AUC coexist with many false alarms?
Yes. The observed ROC AUC of 0.9844 measures ranking across thresholds. The reported false positives describe one decision rule. Prevalence and threshold choice matter in operation.
#87. What does the first probability mean?
The selected row received an Attack class estimate of about 71.79%. It describes that row under the fitted estimator. It is neither overall accuracy nor evidence of calibrated field risk.
#88. Why not deploy the perfect synthetic model?
Its 5,000 test rows come from the same profile generator as its training examples. Perfect separation can reflect generator rules and provides no field false-positive estimate.
#89. Why are 42 columns still insufficient?
The values must match exporter units, windows, ordering, types and semantics. Only two mappings have equivalent definitions. Filling the remaining fields would create unsupported evidence.
#90. How do you protect model loading?
Read bounded bytes and compare them to reviewed project digests before deserializing the same buffer. Protect the program containing the pins because a privileged local change could alter them.
---
19  Incident response
#91. Why preserve original detection evidence?
An investigator may disagree with the original signal. Keeping the observation and subsequent reasoning separate lets an auditor reconstruct both without rewriting history.
#92. What does an alert assignment represent?
It links an eligible responder to the case. It does not prove an investigation has started. Acknowledgement, investigation notes and closure are separate recorded actions.
#93. When is a false positive appropriate?
An investigator may find that observed activity was legitimate in context. Record the reason and preserve the evidence so later reviewers can evaluate the classification.
#94. What does email accepted mean?
The SMTP provider accepted the submission. Delivery beyond that provider remains unknown. The tests exercise a mock callback and record the observed status and attempt count.
#95. Does every event have a notification row?
No. The implemented automatic history links persisted rule alerts. A standalone event, an offline evaluation or an unrelated email test cannot be assumed to have the same linkage.
---
20  Backup and recovery
#96. Why use SQLite’s backup API?
It obtains a coherent database snapshot through SQLite. A direct copy while the application writes could capture an inconsistent file or omit associated journal state.
#97. What does SHA-256 verification prove?
It detects a mismatch against the recorded digest. A local administrator could replace both the snapshot and its manifest, so independent protection remains important.
#98. Why close the application before restoration?
An active database handle can interfere with replacement and retain stale state. The offline workflow acquires a maintenance lock, stages a copy and validates the replacement.
#99. Which records are protected from cleanup?
Unresolved incident evidence and retained dependencies are preserved. Protected pre-migration and safety copies remain ineligible. A verified recovery survivor must remain.
#100. Why disable automatic deletion by default?
The operator has to choose ages that meet investigation and record obligations. A preview and explicit opt-in make the effects reviewable before automation starts.
---
21  Testing and examination
#101. Why report 316 passes when 317 tests ran?
The discovery count includes one existing Windows symlink privilege skip. It is a test environment limitation. No failure, error or ResourceWarning occurred in the final runs.
#102. What does 137.9 percent CPU mean?
Process CPU seconds were divided by elapsed seconds using one core as 100%. Parallel libraries and fixture training consumed more than one core on average during that short run.
#103. How would you demonstrate the system safely?
Start in a clean disposable copy, use synthetic accounts and in-memory metadata, show the investigation and backup and run the integrated recovery test. Never require external traffic or real mail.
#104. How was packaging verified?
The Windows folder was extracted independently and its private interpreter ran setup and the desktop. The installer used temporary destinations for shortcuts, tested duplicate refusal and removed unchanged files.
#105. What prevents an enterprise-readiness claim?
The project lacks independent field evaluation, protected remote evidence, full endpoint enforcement and separate clean-machine certification. The verified scope is a local Windows academic prototype.