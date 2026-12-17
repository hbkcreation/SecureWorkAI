# D60 Regression Fix Report

## Initial results

The supplied baseline reported 239 tests, 236 passed, 2 errors, and 1 skipped. The first local traced run, before corrections, ran 239 tests and reproduced both reported errors: the SQLite file remained open during temporary-directory cleanup, and the Windows launcher test could not resolve the Unix-only `true` executable. It also reported one performance test failure under allocation tracing (12.52 seconds against a 5 second limit) and one skipped test. The test totals in the supplied summary and this traced run differ by one outcome; the traced run's actual result is recorded here as observed.

## Confirmed root causes

1. `test_database_manager.py` used `with sqlite3.connect(...)`. SQLite's connection context manager commits or rolls back but does not close the connection. On Windows, that open test connection prevented `TemporaryDirectory` from deleting `events.db`.
2. `test_rule_ids_and_workspace.py` approved `true`, a Unix utility that is not installed on Windows. `launch()` correctly validates the executable and raised `FileNotFoundError` before creating a process.
3. Resource tracing found unclosed file objects in the email configuration test and USB policy test. The initial interpreter-shutdown socket warning came from the website proxy test fixture, which shut down its HTTP server without closing its listening socket; client socket cleanup was also made exception-safe.

## Files changed

- `tests/test_database_manager.py`
- `tests/test_event_store.py`
- `tests/test_rule_ids_and_workspace.py`
- `tests/test_alerts_email_verification.py`
- `tests/test_network_monitor.py`
- `tests/test_website_filter.py`
- `docs/D60_REGRESSION_FIX_REPORT.md`

No production database or launcher behavior needed changing. The manager and event store implementations inspected for this task already used `contextlib.closing` around database handles and separate connection transaction contexts. In particular, backup source and destination handles are both closed even if backup verification raises.

## Changes and regression coverage

- The audit query test now combines `closing()` with the connection transaction context, retaining commit and rollback behavior while reliably closing the handle.
- The manager test renames and removes both the live database and its verified backup after initialization, insertion, search, health checks, audit logging, backup, and backup retrieval.
- The event store test renames and removes its database after save and retrieval operations.
- The workspace test uses the current Python executable as the approved executable, keeps the unauthorized-app rejection assertion, and terminates and waits for the launched process in a `finally` block. Production allowlisting and the `shell=False` launch contract are unchanged.
- The email and policy tests now close their file handles with context managers.
- The website proxy fixture closes its HTTP server socket after shutdown; raw client sockets also close through `finally`.

## Resource warning investigation

The requested command was run before and after cleanup:

```powershell
.\.venv\Scripts\python.exe -X tracemalloc=10 -W always::ResourceWarning -m unittest discover -s tests
```

The first run traced the email configuration file, USB policy file, and database connection to test lines using bare `open()` or a SQLite connection context without `closing()`. Those file/database leaks were corrected. The first run also ended with an unclosed loopback socket warning; website test fixture cleanup was corrected by closing the HTTP server and making client socket closure exception-safe. The post-fix traced run emitted no `ResourceWarning` for files, SQLite connections, or sockets. Its performance assertion still failed because tracing made the flow test take 13.44 seconds against its 5 second timing threshold; the same test passed in the normal full suite.

The suite also prints scikit-learn `UserWarning` messages about propagation of configuration through joblib workers. These are not `ResourceWarning` messages and were outside this resource cleanup change.

## Actual focused results

All requested focused commands passed after the changes:

| Command selection | Tests | Result |
| --- | ---: | --- |
| `test_database_manager.py` | 2 | Passed |
| `test_event_store.py` | 6 | Passed |
| `test_rule_ids_and_workspace.py` | 11 | Passed |

## Full regression and dependency results

`.\.venv\Scripts\python.exe -m pip check` reported `No broken requirements found.`

`.\.venv\Scripts\python.exe -m unittest discover -s tests -v` completed with:

- 240 tests run
- 239 passed
- 0 failures
- 0 errors
- 1 skipped (the existing skip; no new tests were skipped)

## Security boundaries preserved

The changes are test cleanup and regression coverage only. Application allowlisting still rejects unauthorized applications, process launch still uses an argument list with `shell=False`, and no production authentication, device policy, IDS compatibility gate, packet handling, external storage export, data, or model behavior was changed as part of this milestone.

## Remaining limitations and next DBMS work

- The allocation-traced run cannot satisfy a strict wall-clock performance assertion because `tracemalloc` changes execution time. The untraced full suite passes the threshold.
- Database migration tracking currently seeds schema version 1. A next milestone should define forward-only migration ordering, per-migration transactions, and recovery behavior for partially applied upgrades.
- Before expanding database administration features, define backup retention and restore validation, audit event coverage and tamper expectations, and database integrity/locking behavior under concurrent UI and IDS access.
- Keep storage export blocked until its separate security and authorization requirements are met.

## Git state

The workspace contained unrelated pre-existing modifications, deletions, and untracked files at the start of this task. They were left intact. The D60 changes were not committed or pushed.
