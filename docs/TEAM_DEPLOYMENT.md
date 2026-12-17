# SecureWork Team for Windows x64

This edition gives a small team one account directory, a role-based launcher and a live admin console. It runs separately from SecureWork AI Desktop. Install Team on each computer. Initialize only one server. Keep it running while people use Team.

**Scope**. The workspace checks every launch. Users can open other programs directly through Windows, browse elsewhere after opening a site, or keep using an already running app. Revocation stops future Team requests. It does not terminate Windows processes. For Windows launch controls on another dedicated PC, follow [Staff PC setup](STAFF_PC_SETUP.md). The optional Windows policy uses a separate local administrator console. This pilot has no remote shell, screen recording, global process monitoring, or Windows login integration.

## 1. Prepare the server computer

1. Use a private, access-controlled network and a stable private IPv4 address on the server PC. Use a dedicated Windows profile for the operator. Keep the server profile, database, keys and exported reports private. Use a separate limited Windows account for staff. Anyone with access to server files may control the deployment.
2. Check the Windows ZIP hash against the separately supplied SHA256SUMS.txt. The build is unsigned. Extract the ZIP completely to a short local folder. Run **Install Team.cmd** from that folder. Enter INSTALL and optionally YES for the desktop icon. Installation is per Windows user. For portable use, skip installation and open **SecureWork_Team.exe** in the extracted folder.
3. Open **%LOCALAPPDATA%\Programs\SecureWork Team** in File Explorer or use the extracted portable directory. The installed program is SecureWork_Team.exe.
4. For a small lab, use the built-in SQLite database on the server PC. All clients still connect through HTTPS. Do not share or copy a live SQLite file. For PostgreSQL, provision a dedicated empty database with a private, non-superuser owner first. In the same server terminal for initialization and every start, supply **SECUREWORK_TEAM_DATABASE_URL** using your approved secret manager. Use a PostgreSQL URI beginning with **postgresql://**. Use verified TLS to any remote database. Never distribute this value to clients. Team does not install PostgreSQL or create database users.
5. Once only, open **Initialize Team server.cmd** or run the first command below. Enter the server PC's private LAN IPv4 address. The default 127.0.0.1 only works on the same computer. Choose your own first admin name and a unique password of 12 to 128 characters. No existing Desktop login is imported. The server operator's Team profile is automatically enrolled.
6. Open **Start Team server.cmd** or run the second command. Keep its console open. Stop with Ctrl+C. Restart this step after reboot. If needed, have IT permit inbound TCP 8743 from the intended private clients only. No firewall or router settings are changed by the program. Do not publish the server on the internet.

```powershell
.\SecureWork_Team.exe --init
.\SecureWork_Team.exe --server
```

The initialization screen prints the public profile location and certificate SHA-256. Distribute **only join.json** from **%LOCALAPPDATA%\SecureWorkAI\Team\Server** to approved staff. Communicate the fingerprint separately. Never send the Server folder or a Client folder. If a client profile is already configured, use a fresh Windows operator profile for server initialization.

## 2. Set up roles and permissions

Open SecureWork Team from Start on the server and sign in with the new Team administrator. The server process stays open separately.

- **Users → Add role** creates a group such as finance. Names use letters, digits, underscores, dots and dashes. Use **Add user** to choose one role per account. The administrator role grants full management rights. Distribute each initial password privately and have staff select **Workspace → Change password**. **Assign role**, **Disable**, **Enable** and **Reset password** invalidate that account's existing sessions.
- **Permissions → Allow app** assigns a label and the SHA-256 of an installed Windows EXE to one role. Select a reviewed copy on the administrator PC. Install the same version on each client separately. Approve trusted programs in protected locations. Avoid shells, interpreters, installers and generic launchers. After an update, review the new file and remove the old grant. The server never distributes an executable or supplies arguments.
- **Allow website** accepts a simple HTTPS URL such as https://example.org/docs with a lowercase hostname. No credentials, port, query or fragment. Opening uses the default browser. Only the initial link is checked.
- **Remove** withdraws a selected permission. A role starts with an empty workspace. Grant separately to each role including administrators if needed.

## 3. Enroll each user on each PC

1. Install or extract the same package. Open SecureWork Team. Do not initialize a second server.
2. Choose **Import server profile**. Select join.json. Compare the displayed fingerprint with the operator before accepting. Sign in with the user's Team credentials. A valid first login creates a pending request.
3. Read the client ID shown above the sign-in fields to the administrator through a trusted channel. The admin compares the entire ID in **Devices → Approve**. Device names are self-reported. A client ID represents one Windows profile and a local secret, not hardware attestation. Profiles must never be cloned. Block lost clients.
4. Sign in again. Select a Workspace row and **Open selected**. Choose the installed EXE for an app or let the browser open an approved link. A missing, changed or unapproved executable is denied. No automatic launch occurs.
5. Use **Sign out** when finished. When offline the workspace locks. After the server returns, sign in again. Five failed password attempts lock the account for five minutes.

## 4. Monitor and respond

- **Sessions** refreshes about every five seconds. Online indicates a heartbeat in the last 30 seconds. A stale entry can remain until expiry. **Revoke session** ends that Team session. Block the client or disable the account to prevent a new sign-in. Tokens rotate during active use and sessions have an eight-hour maximum.
- **Activity** shows the latest 200 records. Server authorizations and client-reported open requests are different events. Neither proves time spent in a program. The client reports managed requests, never an inventory of other applications.
- **Alerts** includes lockouts, denied launches and shared rule-alert counts. Select an alert to acknowledge or resolve it. **Save report** saves JSON containing the current session list, recent 200 alerts and 200 activity rows, and up to 100 recent device summaries. Protect reports as personal information. Timestamps in JSON are Unix seconds. UI times use the viewer's local clock.
- **Workspace → Share IDS summary** is optional. It needs the standalone Desktop schema 5 database in this Windows profile and a separate authorized local login with alerts and network metadata viewing permissions. Local authentication is recorded locally. The button submits one snapshot of the latest monitoring session counters and unresolved rule counts by severity. A repeated share may repeat an alert. Client-reported counts may predate the current user. They are not proof of user behavior. Team sends no raw packets, IP list, local credentials, ML models or alert descriptions. **IDS summaries** shows the last share per session. This never starts capture.
- Give users notice about activity records, restrict administrative access and set a retention and backup schedule before using real data. The server retains records until managed by the operator. There is no automatic purge.

## 5. Verify and maintain

On two computers, approve one staff profile, sign in and check Sessions on the operator PC. Add a test permission to the staff role, verify a second role cannot see it, then remove it. Revoke the session, check the client returns to sign-in and confirm a blocked device cannot return. Test server loss with no unsaved work. If connection fails check server status, LAN address, system clocks, certificate and firewall. Never bypass certificate verification.

Keep protected backups of the entire server profile and database together. Stop the server before a file backup. Use PostgreSQL's backup procedure for PostgreSQL. The certificate is self-signed, pinned to the chosen IP and valid for 365 days. For a server IP change with a SQLite lab database, stop the server and client, then use Change Team IPv4.cmd. Distribute the renewed profile and reissue staff links. Automatic certificate renewal, failover, unattended service startup, password recovery for a lost sole administrator and hardware enrollment are outside this build. Keep a second trusted administrator on a separately approved profile. The server serializes policy decisions for small deployments. Load and independent security review are pending.

For removal close Team and the server, rerun Install Team.cmd from the same original extracted ZIP and enter UNINSTALL. The installer removes unchanged program files and its own shortcuts. The private profile under %LOCALAPPDATA%\SecureWorkAI\Team remains. Keep or securely retire it under your data policy. Existing standalone data stays separate.

## Developer verification

Use CPython 3.14 x64 in an isolated environment. Install requirements-team.txt, run **python -m pytest -q team_tests** and use **python -m team.server --init** then **python -m team.server --server** for source operation. Launch the client with **python scripts/team_entry.py**. The optional scripts/test_team_pg.py requires the disposable Windows PostgreSQL 17.12 binaries under release/pg-test/engine/bin. It starts its own random-port loopback cluster. Never set SW_TEST_EMPTY_PG to a real database.

Windows rebuilding in the original project requires the verified release/windows-stage runtime and manifest, release/securework.ico, release/central-env and the .NET Framework x64 compiler. Run **python scripts/build_team.py**. The source archive excludes the prebuilt runtime, test database engine, actual accounts, profiles and credentials. SecureWork_Team.exe accepts **--verify** for isolated checks. The builder tests the included installer with its own temporary shortcut paths.
