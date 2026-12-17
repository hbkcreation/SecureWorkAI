# Integrated desktop verification

tests/test_complete_desktop.py runs one private database through the desktop and service layers. Tests explicitly avoid the legacy and production stores. An earlier fixture separately verifies synthetic migration.

1. Provision the database directly, open Qt offscreen and submit the administrator login form. Wait for the dashboard health worker.
2. Approve the current Python executable and pass through the authenticated launch service with an injected process double. The existing launch test also starts a real local executable. The integrated run leaves no third-party application open.
3. Open Detection. Run an isolated synthetic classifier fitted in the temporary test directory. Verify the 5,000-row evaluation and its audit entry. Confirm live inference stays gated.
4. Reuse the same administrator, identity authority and SQLite file for user creation, analyst assignment, session revocation and fresh login. Register a synthetic device and evaluate policy. Simulated metadata recording exercises a writer queue and session closure. It never requests a hardware interface.
5. Feed two packet metadata records to a test-configured rule engine. Persist the resulting alert, observe a single mock provider acceptance, then assign, acknowledge, investigate, annotate and resolve it. Read the assignment audit.
6. Insert an aged event, verify a snapshot, preview and apply an authorized deletion. Check the count. Log out and close the application and workers before recovery. Authenticate again under the offline procedure, restore the event, confirm integrity and earlier alert disposition, check session invalidation, then sign in and log out again.

The order intentionally places desktop shutdown before replacement. GUI evidence, database assertions and provider mocks exercise different boundaries. No real email, live traffic, adapter changes, real credential import or production restore occurred.

An additional offscreen pass copied the original pinned models and the official partitions into a disposable application directory. It exercised the actual Detection page and checked for all 82,332 test rows, then closed workers and discarded the copy. The captured result in academic_deliverables/screenshots/offline.png shows 89.94 percent accuracy, F1 0.914, 19.47 percent FPR, 8,541 overlapping rows and live inference disabled. Both saved model and dataset locations were read only.

317 tests twice. 316 passed, one existing privilege skip in each, no ResourceWarning. Dependencies and static checks passed. 30 original checksums verified.
