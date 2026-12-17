# Live IDS validation

The rules run independently of the model. They examine metadata for distinct TCP destination ports, bare SYN counts and source packet rate. Default thresholds are 20 ports, 100 SYNs and 2,000 packets within ten seconds. A repeated rule/source/target is suppressed for 30 seconds. These are heuristic signals. Do not interpret thresholds as measured attack probabilities.

Tracking now retains only the most recent distinct ports needed to reach threshold, and timestamp deques stop growing at threshold. Each key map has a 4,096-key default LRU limit including cooldown state. A paused or stopped session clears window history. Eviction can lose context and cooldown suppression. Regressing or nonfinite timestamps are rejected. Both conditions have visible counters. Rule detections enter the bounded 1,024-item database writer before email coordination. The live display retains a bounded recent history. Persistent rule alerts retain endpoints without manufacturing model events.

Focused discovery passed 46 tests across rule limits, existing rules, feature validation, flow timing, performance paths and end-to-end storage, investigation and delivery with an injected mock. Deliberate exception paths produce diagnostic logging. The tests exercise synthetic PacketRecord inputs and offline fixtures. No external traffic, application payload or real provider was used. Hardware-specific loss rates and field accuracy remain unmeasured.

Full discovery ran 313 in 94.552 seconds, 312 passed and the existing Windows privilege check skipped.
