# Install the Windows desktop

Use Windows 10 or 11 x64 and CPython 3.14 x64 with the Python launcher. The tested interpreter was 3.14.4. Use an ordinary account and a local writable folder protected by Windows permissions. Avoid shared folders, junctions and network drives. Check the archive with Get-FileHash and the separately provided SHA-256. Extract all files to a new folder. Keep the directory structure. Open PowerShell at the root beside requirements.txt. Clear old SECUREWORK_* path overrides and credentials from the launch environment.

## Clean installation only

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-win-cp314-x64.lock
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m app.database.setup
.\.venv\Scripts\python.exe -m app.main
```

Stop on any error. The hash-pinned dependency command requires an approved package index or an equivalent local wheel repository. The eight direct requirements and Windows lock target this interpreter and architecture. No environment or drivers are bundled. Existing development environments should be reused.

Setup asks for a username of 3 to 64 characters beginning with a letter or digit, using ASCII letters, digits, dots, underscores or hyphens. Enter and repeat a unique password of at least 12 characters at the hidden prompts. Setup creates data and config directories, validates a staged database, grants administrator and activates database authentication. Keep credentials in a secure vault. There is no shipped password or automatic import. Backup schedules and cleanup start disabled. For later runs use only the last command.

## Existing installations

Read [the production procedure](docs/PRODUCTION_MIGRATION_GUIDE.md) first. With all clients closed and independent backups verified, the authorized operator can run the following command and type UPGRADE. It uses the existing database and preserves its authentication source.

```powershell
.\.venv\Scripts\python.exe -m app.database.setup --upgrade
```

A separate legacy import requires an existing legacy administrator account selected by the operator. Follow the migration guide. Never initialize over a missing or damaged production database.

## Optional integrations and troubleshooting

- Monitoring needs a compatible USB Wi-Fi adapter and a compatible Npcap installation from an authorized source. Driver installation may require an administrator. Ordinary desktop evaluation needs neither capture privileges nor Npcap. Obtain authorization before capture. Configure local device policy as described in the administrator manual.
- Missing model warnings are expected without separately authorized offline assets. Normal database administration and rule detection do not require those files.
- Missing Python modules usually mean a different interpreter was used. Confirm the path and rerun pip check. For a Qt platform error, verify Windows x64 and the locked PySide6 installation.
- For access denied or a desktop lock, close other instances and check directory permissions. For an interrupted maintenance marker preserve the data folder and follow [recovery](docs/DATABASE_BACKUP_RECOVERY.md). Never delete a database to clear a login error.
- For an unexpected login failure check the intended installation, authentication authority and lockout time with an administrator. A role change requires a fresh sign-in.
