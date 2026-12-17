1  Prepare the classroom lab
Use the extracted final source on Windows x64. Place the academic_deliverables directory in that source root. Open PowerShell beside requirements.txt. On a new installation with Python 3.14, create a private environment and install the locked requirements. Reuse the existing environment in the development copy.
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-win-cp314-x64.lock
.\.venv\Scripts\python.exe -m pip check
#Run the disposable check
.\.venv\Scripts\python.exe academic_deliverables\source\demo_lab.py --check
The check must report the disposable lab, role, adapter, flow, alert, backup, sign-in and offline prediction. It creates a fresh temporary database, generates a unique secret and trains a small seed-42 synthetic fixture inside the temporary folder. No existing user or production data is needed. Missing UNSW model messages are expected here.
#Start the interactive demonstration
.\.venv\Scripts\python.exe academic_deliverables\source\demo_lab.py
Click Sign in with the prefilled masked one-run credential. The helper creates the administrator for this isolated exercise only. Close the login window after logout. Start a new run for a new session. No credential recovery is provided for the temporary lab.
---
2  Identity, devices and workspace
#Minutes 1 to 3
Point out the signed-in Lab.Admin identity, one stored alert, an idle capture, a restricted network adapter and the latest verified backup. Explain why the live counters can be zero while the database contains earlier evidence.
Open Database and select Users. Show Lab.Reviewer and its analyst role. In Roles locate the grants for alert investigation and compare user administration. Select Sessions to show the current session. No bearer token should appear. Use the integrated test on page 4 to demonstrate user creation and assignment with hidden credentials.
#Minutes 3 to 5
Select Devices and inspect the network adapter. Compare Device activity with Decisions. The helper registered a mock adapter and evaluated it before sign-in. In Policies use Save policy with key lab.restrict, target classification, value network_adapter, decision restrict, priority 100 and enabled yes. Confirm and find the new row. The earlier decision remains historical.
Open Apps. Discovery is deliberately empty in this lab. Explain that the normal launcher requires administrator approval, a matching digest and current user permission. Use the process test on page 4 to show a real, bounded local Python launch. The integrated launch uses a process double to avoid starting a third-party app.
@screenshots/devices
---
3  Monitoring, incidents and ML
#Minutes 5 to 8
In Database select Monitoring and Flows. The simulated session contains a fixture flow. Filter by TCP or port 443. The rule demonstration separately sends two in-memory PacketRecord objects to a detector configured for two distinct ports. It sends no packets over the network.
Open Alerts and select Classroom observation. Find the analyst ID in Responders. Assign it, acknowledge the alert, start investigation and add a short note describing the fixture. Resolve with a reason. Check Alert history and use Audit to filter for alert.assign. Do not use a real email account. The integrated test checks one mocked submission.
#Minutes 8 to 10
Select Detection, choose Synthetic profiles and evaluate. Explain that perfect separation of generated profiles cannot show real-world accuracy. Point out that live ML remains disabled. For the separate UNSW run use the captured evidence below or a private installation with the authorized pinned assets.
@screenshots/offline
---
4  Recovery, logout and examiner checks
#Minutes 10 to 12
Open Health and inspect foreign-key violations. Under Backups choose Create backup and confirm. Refresh the list, select the new snapshot, run Verify and examine Maintenance log. Show the retention preview. Do not restore against an open desktop. Sign out and close the remaining login window. The temporary fixture directory is removed on exit.
#Repeat the integration evidence
Run these commands in the source root. They require the installed dependency lock. The first covers administrator creation, role assignment, process authorization, simulated flow and rule alert, offline prediction, mocked notification, cleanup, restore and shutdown. The second includes the real local process test. The third covers changed binaries, unauthorized changes and device removal.
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_complete_desktop.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_rule_ids_and_workspace.py -v
.\.venv\Scripts\python.exe -m unittest discover -s tests -p test_workspace_security.py -v
#If a check fails
Stop the demonstration, preserve the error class and use the verified images in screenshots. Identify them as earlier captures. Never switch to real account files or a live network to compensate for an unavailable fixture. Use the recorded limitations when discussing deployment.
