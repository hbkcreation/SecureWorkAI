# D62 offline integration

Two local classifiers were evaluated without changing either saved artifact. app/ml/trusted.py verifies bounded byte buffers against checked-in project digests before deserialization. The bytes checked are the bytes loaded. In-process training fixtures register their own serialized output. An arbitrary file and a mutated fixture were rejected before use. Legacy synthetic experiments can fit a temporary fixture on invalid input but never replace the original. The desktop evaluation path never trains.

Detection offers a model selector, file availability, dimensions and a background evaluation with first-row prediction. It validates the approved partition hashes, feature order, labels, numerical finiteness and probability shape and range. It records the summary and sample classification as ml.offline in audit_records after a second session check. No offline row becomes a live alert. A generic failure message avoids exposing local paths. The audit requires ids.manage and viewing the log requires audit.view. The old CLI demonstration remains offline.

The synthetic artifact stores fitted classes in sorted order. Its descriptive report uses a different order. The evaluation checks fitted labels against stored labels, indexes probabilities by classifier class and orders the confusion matrix explicitly. Live inference remains off for both models. Focused verification passed 27 tests. See ML_MODEL_INVENTORY.md, ML_DATASET_DOCUMENTATION.md and ML_EVALUATION_REPORT.md.

Discovery passed 310 of 311 in 95.989 seconds. One existing privilege skip.
