# Repeat desktop verification

Use a clean Windows evaluation copy with the locked Python 3.14 environment. Run from the root. No real account or setup is needed for discovery. Keep test_000_isolation_bootstrap first. It selects disposable paths and removes any inherited SMTP password. Do not point test fixtures at real data.

```powershell
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m compileall -q app tests
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
.\.venv\Scripts\python.exe -W always::ResourceWarning -m unittest discover -s tests
```

The final runs each executed 317 tests. 316 passed, one Windows privilege test skipped, no failures, errors or ResourceWarning. See [regression results](docs/FINAL_APPLICATION_TEST_REPORT.md) and [benchmarks](docs/PERFORMANCE_TEST_REPORT.md). In a Git working tree also run git diff --check.

For manual acceptance use a disposable new installation. Provision a synthetic administrator. Check sign-in, disabled schedules, Database overview and Users. Create a standard account. Verify it cannot administer the database. Return as administrator, inspect Roles, create a snapshot and check recovery readiness. Preview retention without applying it. Log out and close. Do not enable the proxy, capture, live SMTP or automatic cleanup during these checks. The release smoke helper is restricted to builder-created temporary copies.
