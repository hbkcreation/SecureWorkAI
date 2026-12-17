# SecureWork AI final delivery

Windows desktop 1.0.66, 15 December 2026. The controlled academic demonstration is ready. Public redistribution and production deployment still need independent validation. This report accompanies the D66 archives and D67 materials. Paths are relative to the project root.

## Completion and regression evidence

| Milestone | Verified work | Full suite passed / run | Seconds |
|---|---|---:|---:|
| [D61](D61_GUI_VERIFICATION_REPORT.md) | Desktop navigation, role visibility, health snapshot, accessibility and offscreen walkthrough | 308 / 309 | 100.833 |
| [D62](D62_ML_INTEGRATION_REPORT.md) | Verified model loading, offline evaluation, sample prediction and audit | 310 / 311 | 95.989 |
| [D63](D63_LIVE_IDS_REPORT.md) | Reviewed all 42 inputs, enforced compatibility and bounded rule state | 312 / 313 | 94.552 |
| [D64](D64_BYOD_SECURITY_REPORT.md) | Administrator approval, executable verification, device checks and shutdown | 315 / 316 | 98.068 |
| [D65](D65_FINAL_INTEGRATION_REPORT.md) | Integrated disposable desktop, security checks and measurements | 316 / 317 twice | 117.165 and 114.271 |
| [D66](D66_WINDOWS_PACKAGING_REPORT.md) | Extracted source, native Windows launcher, per-user installer and removal in temporary directories | 316 / 317 | 122.431 |
| [D67](D67_ACADEMIC_REPORT.md) | Academic pack, demo check and warning-enabled regression on extracted source | 316 / 317 | 113.954 |

All rows had zero failures and errors. Each included one skip because Windows denied symbolic link creation with error 1314 in test_symlinked_output_or_deletion_target_is_rejected. No privilege change was made to force that case. No ResourceWarning appeared in the warning-enabled runs. Dependency consistency, compilation and Git whitespace checks passed with Git line-ending notices. The integrated test also passed separately on extracted source. See [test evidence](FINAL_APPLICATION_TEST_REPORT.md) and [tracker](FINAL_APPLICATION_EXECUTION_TRACKER.md).

## Application inventory and scope

- The eight dashboard areas are Overview, Network, Detection, Apps, Websites, Alerts, System and Database. Database groups 21 views into 14 functional modules. They include account and session administration, device inventory, decisions, flow metadata, security events, responders, incident history, notifications, audit, health, backups, retention and maintenance.
- Fresh SQLite schema version 5 contains 26 application tables and 35 foreign keys. [Role matrix](DATABASE_AUTHENTICATION_RBAC.md) lists all 29 permissions across administrator, security_analyst, standard_user and auditor. Argon2id verification uses one selected identity authority. Session revocation, expiry and service authorization apply independently of button visibility.
- Workspace administration requires workspace.manage and users.manage. The service checks path and content approvals before shell-free launch. Changed binaries require renewed approval. Processes run with user rights. There is no OS sandbox, general Windows application blocking or forced child termination.
- Desktop capture requires an approved connected, trusted, unrestricted adapter and an allow decision. Device policy limits application actions. No Windows USB hardware block is installed. Selected-storage export remains blocked. Existing website controls depend on the host configuration. No actual proxy, OS policy or driver change was tested.
- Rule detection covers port scans, SYN floods and high packet rates, with bounded state, cooldowns and visible losses. Flows store metadata without packet payloads. Responders can assign, investigate and resolve alerts. Optional mail was tested with mocks only. SMTP acceptance cannot prove receipt.
- Administration includes snapshot verification, offline recovery, scheduling and retention preview. Authorizations and backup integrity checks were exercised on isolated copies. Local audit data and backups remain accessible to privileged host users. See [security review](FINAL_APPLICATION_SECURITY_REPORT.md) for resource limits, file replacement risks and residual access concerns.

## ML evidence and live decision

| Preserved classifier | Train / test | Accuracy | Precision | Recall | F1 | FPR / FNR |
|---|---:|---:|---:|---:|---:|---:|
| securework_ids.joblib, UNSW-NB15, 42 inputs, 100 trees | 175,341 / 82,332 | 89.9432% | 85.9994% | 97.6286% | 91.4458% | 19.4730% / 2.3714% |
| live_synthetic_rf.joblib, 12 inputs, 80 trees | 15,000 / 5,000 | 100% | 100% | 100% | 100% | 0% / 0% |

Both are random forests. The first uses a fitted preprocessing pipeline. Attack-positive ROC AUC was 0.984421. There were 29,795 true negatives, 7,205 false positives, 1,075 false negatives and 44,257 true positives. Feature hashes matched training rows for 8,541 test records including 296 conflicting labels. Accuracy on the unmatched subset was 89.3862%. Repeated use of the test split limits interpretation. The four-class synthetic scores use macro averaging and group non-normal labels for error rates. These describe a generator only.

Live ML remains disabled. Protocol and endpoint equality are the only equivalent mappings, with observed ports required for equality. There are 24 partial and 16 further blocked mappings. No missing value was fabricated. The separate rule path works without either model. A new model needs authorized labels and matching field semantics. See [model inventory](ML_MODEL_INVENTORY.md), [measurements](ML_EVALUATION_REPORT.md) and [compatibility matrix](IDS_FEATURE_COMPATIBILITY_MATRIX.md).

## Local measurements and preservation

On Windows 11 AMD64 with CPython 3.14.4, the disposable offscreen workflow took 6.164 s wall time and 8.500 s process CPU including parallel fixture training. Final resident memory was 284.79 MiB. After imports, login display took 76.49 ms, login through dashboard 638.13 ms and logout through shutdown 158.99 ms. Separate measurements included 100 event inserts in 2188.65 ms, 10 alert creations in 284.58 ms, search in 23.04 ms, 500 flows in 156.34 ms, panel load in 107.96 ms, backup in 76.58 ms and verification in 60.28 ms. These are local observations. See [performance conditions](FINAL_APPLICATION_PERFORMANCE_REPORT.md).

All 30 baseline file sizes and SHA-256 values matched after packaging, including the production database, credentials, original assets, configuration, recovery material and D60 archive. The preserved recovery snapshot also passed its recorded digest and immutable read-only SQLite integrity check. No production migration, credential import, real email, external attack or live sensitive capture was performed. No automatic commit or push was made.

## Release files

Each file below is under release/ with a separate .sha256 file. [Application manifest](../release/Application_Manifest.json) identifies the D66 artifacts. Each D66 ZIP includes RELEASE_MANIFEST.json. ZIP readback and digest comparisons passed. The preserved D60 release is separate.

| File | SHA-256 |
|---|---|
| SecureWork_AI_Final_Source.zip | d431c98b1513f3de5e3634daaf064cf41400639586c8f22110234162ee195884 |
| SecureWork_AI_Windows.zip | aa376a7817e9d30cf2bbdc727798be1a5816175452bb6c1f19045e89f383aec4 |
| SecureWork_AI_Setup.exe | 04e92ef07c444523b859b3c2c83aa1a0b38f1577e9212333c8751481ee77187c |
| SecureWork_AI_Academic.zip | dccb8cb938e144d13985ad2f8088b706b3f476d2e87649fbae4025d3176aed93 |
| SecureWork_AI_Final_DBMS.zip | 1974782cfd49b7e010198336c569d4fa7f4d461a8f000900fdb98b51f66a5e49 |

The launcher is release/windows-stage/SecureWork_AI.exe and sits at the root of the portable ZIP. Keep its runtime beside it. The installer contains the same distribution. Each extracted build passed isolated checks. Setup verification used temporary application and shortcut directories, checked duplicate refusal, launched the installed app and removed it. The tests used this host, with no installation on a separate clean PC.

## Install and run

Use one option in a new private directory on Windows 11 x64. Start PowerShell in the project root. Check the applicable hash with Get-FileHash against the table before running any package. Stop on errors. Use an ordinary account. Do not override publisher policy. For Windows builds you need the standard Windows runtime, .NET Framework 4.x and Windows Script Host for installer shortcuts.

### Per-user setup

~~~powershell
Get-FileHash .\release\SecureWork_AI_Setup.exe -Algorithm SHA256
.\release\SecureWork_AI_Setup.exe
~~~

Enter INSTALL, then YES only if a desktop shortcut is wanted. Open SecureWork AI from Start or run the following command.

~~~powershell
& "$env:LOCALAPPDATA\Programs\SecureWork AI\SecureWork_AI.exe"
~~~

On the first Windows launch enter SETUP and choose a new administrator identity and unique password of at least 12 characters. Subsequent launches open sign-in. Both Windows variants share %LOCALAPPDATA%\SecureWorkAI\Desktop. To uninstall, close the app, rerun setup and type UNINSTALL. Private data remains.

### Portable alternative

~~~powershell
Get-FileHash .\release\SecureWork_AI_Windows.zip -Algorithm SHA256
Expand-Archive -LiteralPath .\release\SecureWork_AI_Windows.zip -DestinationPath .\SWPortable
.\SWPortable\SecureWork_AI.exe --verify
.\SWPortable\SecureWork_AI.exe
~~~

### Source alternative

Use a clean PowerShell environment without old SECUREWORK_* overrides. These commands are for a new source extraction only. Keep the existing project .venv and production data unchanged.

~~~powershell
Get-FileHash .\release\SecureWork_AI_Final_Source.zip -Algorithm SHA256
Expand-Archive -LiteralPath .\release\SecureWork_AI_Final_Source.zip -DestinationPath .\SWSource
Set-Location .\SWSource
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-win-cp314-x64.lock
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m app.database.setup
.\.venv\Scripts\python.exe -m app.main
~~~

Run the setup module only once on fresh data. Enter a new administrator name and password when prompted. Use the last command for later starts. See [source installation](../INSTALLATION_GUIDE.md) and [Windows installation](WINDOWS_INSTALL.md). No private credentials, production database, owner models, raw datasets or capture driver ship with these builds. For original offline results follow [asset placement](ML_DATASET_DOCUMENTATION.md). Live capture requires separate authorization and compatible driver support.

## Academic submission

- [35-page report](../academic_deliverables/SecureWork_AI_Project_Report.pdf) and [editable Word version](../academic_deliverables/SecureWork_AI_Project_Report.docx)
- [PowerPoint with 17 slides](../academic_deliverables/SecureWork_AI_Presentation.pptx)
- [105 viva questions and answers](../academic_deliverables/SecureWork_AI_Viva_Questions.pdf)
- [Demonstration guide](../academic_deliverables/SecureWork_AI_Demonstration_Guide.pdf) and [temporary lab](../academic_deliverables/source/demo_lab.py)
- [Index of 21 diagrams, seven screenshots, two graphs, editable sources and evidence](../academic_deliverables/README.md)

The classroom lab uses the extracted source runtime with generated accounts and synthetic fixtures. It requires no production setup. Fill the personal and institutional placeholders and obtain actual signatures before submission. PDFs and all slides were rendered. DOCX structure and media passed validation. LibreOffice was unavailable for a Word layout check, and native Office rendering was not tested.

## Readiness

Suitable for an academic review on a compatible, authorized Windows host. The application and installer are unsigned. Review redistribution rights and dependency notices, sign and test on independent target machines, and assess accessibility, driver behavior, load and recovery before wider use. Live inference, hardware enforcement, selected-storage export and tamper-resistant off-host audit are outside the verified capability. No field accuracy, production security certification or independent penetration assessment is claimed.
