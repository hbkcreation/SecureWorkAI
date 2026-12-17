# SecureWork AI Team | D68 to D76

Keep standalone data, desktop packages and the older agent API separate. No production migrations, password imports, automatic remote execution, OS policy changes, or capture during verification. The managed workspace enforces the launch list inside its own interface. Use only temporary accounts in tests. Baseline verified 44 protected files plus the current desktop inventory.

## Status on 16 December 2026

D68 through D76 implemented as a separate Windows pilot. No real server or user provisioned. Next field step is the two-PC checklist in TEAM_DEPLOYMENT.md. No cross-machine or production readiness claim.

- D68 Verified idempotent schema, rollback, foreign keys and FastAPI readiness with SQLite and a disposable PostgreSQL 17.12 loopback cluster. PostgreSQL needed a Windows token outside the sandbox and a private pytest directory.

- D69 Verified account creation, role isolation, password checks, lockout and invalidation on disable. Argon2id hashes and hashed opaque session tokens only.

- D70 Verified pending, approve, block and device binding with separate simulated clients. Public join profile and pinned HTTPS transport added. Live TLS test scheduled for D75.

- D71 Verified grants, role checks, file version mismatch, removal, and HTTPS restrictions with mocked process creation. Windows holds a read handle through launch.

- D72 Verified admin presence, activity, sign-out and employee-only view using offscreen Qt. Five-second polling and 30-second stale threshold.

- D73 Verified central security alerts and analyst workflow, constrained device-reported summaries, and local account checks on a disposable standalone database. Reports export recent records only.

- D74 Verified rotating refresh hashes, expiration checks, remote revoke, revoked refresh and replay denial. Policy is fetched each poll and checked on every launch.

- D75 Final suite passed 12 of 12 in the SQLite run and 12 of 12 in the disposable PostgreSQL run. The pair-of-windows UI test and local snapshot test always use disposable SQLite. The HTTPS service test and policy suite exercised both backends. Verified session expiry, password change, loss of server and rejection of the wrong certificate. No physical second PC used.

- D76 Verified Windows ZIP extraction and script-driven install, Start and desktop shortcuts, duplicate refusal, installed app and selective removal under temporary paths. The independent self-extracting installer failed with Windows error 225 and was removed by Windows. It is excluded from distribution. No security settings were changed. Use Install Team.cmd inside the extracted ZIP. App verification checks inventory, Qt startup, identity imports, PostgreSQL driver and an isolated HTTPS transaction sequence.

## Release evidence

- Original standalone suite ran 324 tests, with 323 passes and one skip. Prior hashes still matched 44 protected files and the original desktop inventory.
- Ruff checks E4, E7, E9, F and I passed for new Python files. Process creation in launch policy tests was mocked. No live capture, real credentials, actual account changes or permanent desktop shortcuts were used.
- Outputs are under release/team. Use SecureWork_Team_Windows.zip for installation, SecureWork_Team_Source.zip for review and SHA256SUMS.txt for integrity checks. The package is unsigned. Verify origin before use.
- Before wider use, check two physical PCs, deployment access controls, private LAN reachability, backups, retention, expected workload and certificate lifecycle. Windows-wide restrictions are outside this edition.

## Managed PC pilot | 1.0.77

- Built a separate Windows edition under release/team-policy. The previous server, installed app, account data and release/team ZIP were not replaced.
- Dashboard administrators can issue a private PC link, review a catalog of selected programs, allow app hashes and HTTPS addresses by role, and remove permissions. The link reads a single person's role policy and submits status and selected filenames and hashes. It cannot administer the server.
- The staff PC console generates AppLocker and per-account Edge rules locally. IT must run Audit and check the desktop before Enforce. The console requires a separate, signed-in local standard user, another IT account, AppLocker tools and Application Identity. Restore uses local recovery state. See STAFF_PC_SETUP.md.
- The Team suite passed 17 checks each under the SQLite and disposable PostgreSQL runners. Tests include role isolation, Qt link creation, permission withdrawal, TLS, XML inspection and simulated policy application. PowerShell syntax passed. Local Windows policy writes were intentionally excluded. AppLocker management cmdlets were absent on the development computer. A real second-PC acceptance test remains open.
- The standalone source fixes active proxy tunnel revocation, preserves filtering when the final grant is removed and applies a saved local list for non-editors. This is separate from Team. The standalone suite passed 327 checks with one skip, including 26 website checks. No client settings or live accounts were changed.
