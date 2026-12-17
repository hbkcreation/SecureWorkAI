# Synthetic workflow verification

See tests/test_final_workflow.py, test_administration.py, test_console.py and test_main_entry.py. The workflow uses a temporary database and synthetic Argon2id file, a generated initial administrator and real service transactions. No capture interface or email transport is needed.

1. For each input schema 0 through 5, seed an event, initialize twice, compare its ID and message, history 1 through 5, foreign keys and integrity. Each older fixture has a protected verified snapshot. Manager tests also exercise migration errors and future versions.
2. Import a synthetic store, create a user, grant analyst, sign in, revoke by session ID, check invalidation and sign in again. Check actor binding, unqualified assignee rejection and a literal SQL-like filter.
3. Register and evaluate a device. Start simulated monitoring and drain a synthetic flow. Find it by session, protocol and port. Process two metadata records through the existing rule engine. Confirm the original source endpoint, a single mock send and an accepted status. A rule detection is stored as alert evidence. It does not synthesize model attributes.
4. Assign, acknowledge, investigate, add a note, resolve and find the assignment audit record. Save an old event. Create and verify a managed snapshot. Preview and confirm age cleanup. Verify the event disappears.
5. Restore under the offline lock, confirm the event count, integrity, prior resolution, session invalidation, fresh login and logout. GUI shutdown, timers and worker cleanup are complementary tests. No live delivery or traffic claims follow from the mocks.
