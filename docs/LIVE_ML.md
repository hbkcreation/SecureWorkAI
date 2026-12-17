# Live flow analysis in SecureWork AI (Portable)

Reopen the portable dashboard after updating. Sign in with IDS management and network capture permissions, start monitoring on an approved, trusted adapter, then open **Detection**. The live card is above the offline evaluation card.

- **Learning** counts the first 64 completed flows. A new packet triggers completion after at least 30 seconds of flow inactivity. One ongoing connection may produce many packets without completing a flow. Normal browsing across different sites helps. The rolling baseline must have at least four distinct feature vectors.
- **Fitting** builds a Local Outlier Factor model on this session's baseline. The model is local and temporary.
- **Scoring** evaluates subsequent completed flows against their 12 nearest baseline neighbours. A relative density score near one is typical. Scores above the larger of 1.8 and the highest training outlier factor are marked for review. This heuristic can miss attacks or flag legitimate activity. It has no established live accuracy or attack probability.
- **Stop live ML** discards the in-memory model and results while leaving rule IDS and capture alone. **Start live ML** learns a new baseline. Stopping monitoring or signing out also discards the model. Only start with traffic you expect to be ordinary.
- **Skipped** includes incomplete or invalid flows and queue overflow. The scoring queue holds at most 2,048 records. The five most recent results and the last unusual flow are visible in the live card.

The ten inputs are log-transformed duration in milliseconds, four log-transformed per-direction packet and byte counts, log-transformed mean packet size, first-direction packet and byte shares, and two protocol indicators for TCP and UDP. All logarithms use log(1+x). Features use the same transform for learning and scoring. No payloads, addresses, ports or labels are passed to the model. Existing monitoring storage remains separate.

The 42-input UNSW-NB15 classifier and synthetic classifier are offline experiments. No mappings are guessed. An unusual flow creates no automatic attack alert, email, blocking action or central report. Review the independent rule IDS before drawing conclusions.

The portable deployment backup of the previous dashboard, verification prompt and release manifest is under release/live-ml-backup. The standalone ZIP, original models and Team edition were left unchanged. The replay in tests/test_session_anomaly.py uses constructed packet metadata and no network access.
