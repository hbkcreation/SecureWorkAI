# SecureWork AI | Desktop application 1.0.66

SecureWork AI is a Windows BYOD workspace and intrusion monitoring prototype. This release combines local identity, device policy records, metadata monitoring, rule alerts, investigations and database administration in one PySide6 desktop. SQLite schema 5 has 26 application tables. The Database page has 14 functional areas across 21 role-filtered views.

For the self-contained Windows version read [Windows installation](docs/WINDOWS_INSTALL.md). For source installation use the steps below. [Current tests](docs/FINAL_APPLICATION_TEST_REPORT.md), [model evaluation](docs/ML_EVALUATION_REPORT.md) and [workspace controls](docs/WORKSPACE_SECURITY_ARCHITECTURE.md) supersede the D60 baseline reports.

## Current behavior

- Detection evaluates two optional, digest-checked offline models. The dashboard shows model availability, verified backup status, active alerts and drop counters. Live rules operate independently. The 42-input live classifier cannot run with the current extractor.
- An administrator approves executable versions. Standard workspace access permits launching a currently approved version. Desktop monitoring additionally requires a currently connected trusted unrestricted approved USB adapter and an allowing policy.
- [Owner asset placement](docs/ML_DATASET_DOCUMENTATION.md) explains local installation. No asset redistribution rights are assumed.

## Start here

Use a **new private directory** for a clean installation. Extract the archive, open PowerShell there and run the following commands. Setup prompts for the first administrator. It has no default password.

```powershell
py -3.14 -m venv .venv
.\.venv\Scripts\python.exe -m pip install --require-hashes -r requirements-win-cp314-x64.lock
.\.venv\Scripts\python.exe -m pip check
.\.venv\Scripts\python.exe -m app.database.setup
.\.venv\Scripts\python.exe -m app.main
```

For an existing installation stop and read [the migration procedure](docs/PRODUCTION_MIGRATION_GUIDE.md) before starting. No migration or inheritance of real credentials occurs during unpacking.

| Task | Reference |
|---|---|
| Prepare Windows and troubleshoot startup | [Installation](INSTALLATION_GUIDE.md) |
| Use the dashboard or manage incidents | [User manual](USER_MANUAL.md) |
| Manage access, backups and retention | [Administrator manual](ADMINISTRATOR_MANUAL.md) |
| Inspect tables and relationships | [Database reference](DATABASE_DOCUMENTATION.md) |
| Understand trust boundaries and roles | [Security](SECURITY_DOCUMENTATION.md) |
| Repeat verification | [Testing](TESTING_GUIDE.md) |
| Review architecture and delivery | [Project report](docs/FINAL_PROJECT_REPORT.md) and [delivery report](docs/FINAL_DELIVERY_REPORT.md) |

Live ML remains gated. No trained models or datasets are distributed. Hardware enforcement and selected-storage export are unavailable. Read [known limitations](KNOWN_LIMITATIONS.md), [release notes](RELEASE_NOTES.md) and the [change log](CHANGELOG.md) before evaluation.

<details>
<summary>Earlier development notes, superseded for desktop installation and release scope</summary>

# SecureWork AI

SecureWork AI is a final-year B.Tech CSE (AI&ML) project exploring an AI-powered secure BYOD workspace for Windows laptops. This repository implements the Phase 1 foundation, USB verification, network-monitoring foundation, offline Random Forest IDS baseline, and live-feature compatibility audit.

## Current features

- PySide6 sign-in screen and dashboard
- Explicitly provisioned local account with an Argon2id password hash
- Placeholder network connectivity and IDS statuses; USB adapter verification and opt-in packet metadata monitoring
- Basic file and console logging to `logs/securework_ai.log`
- Login → dashboard → logout flow
- USB Wi-Fi adapter status check with a manual dashboard refresh

No account or password is created automatically. Before the first login, create a local account interactively:

```powershell
.\.venv\Scripts\python.exe -m app.security.provision_account
```

The command requests a username and password without echoing the password. It stores only an Argon2id encoded salted hash in `data/accounts.json`; that local file is ignored by Git. Use `--store <path>` only when an explicitly chosen, access-controlled local account-store path is required. Missing, malformed, or inaccessible account storage causes login to fail safely and is never reset by the application.

The Phase 4 Random Forest model is an offline dataset baseline only. Live ML inference, process monitoring, application blocking, VirtualBox integration, and destructive security actions are not implemented.

## Requirements

- Windows 10 or 11
- Python 3.14.4 is the Python version currently used and verified for this project

`requirements.txt` lists the reviewed direct dependencies for the documented
Windows x64 / CPython 3.14.4 target. The fully resolved, hash-checked target
environment is recorded in `requirements-win-cp314-x64.lock`. Dependencies for
later project phases should be added when those features are implemented.

## Setup

Open PowerShell in the project directory. A fresh checkout does not include a
virtual environment; create a local `.venv` with the installed Python
interpreter:

```powershell
python --version
python -m venv .venv
```

The first command should report Python 3.14.4 for the environment documented here. Activate the environment:

```powershell
.\.venv\Scripts\Activate.ps1
```

If PowerShell blocks activation, run `Set-ExecutionPolicy -Scope Process -ExecutionPolicy Bypass` in that terminal, then activate again.

For the documented Windows x64 / CPython 3.14.4 target, install the validated
resolved environment with hash checking:

```powershell
python -m pip install --upgrade pip
python -m pip install --require-hashes -r requirements-win-cp314-x64.lock
```

`requirements.txt` remains the direct-dependency policy. The lock file is
target-specific and must not be treated as portable to another operating
system, architecture, or Python version.

## Run

From the project root, with `.venv` active:

```powershell
python -m app.main
```

Run the documented provisioning command before signing in. Network connectivity
and IDS status remain placeholders; the System Status card reports only the
limited checks the application actually performs and does not claim full system
verification. Packet metadata capture is a separate opt-in feature.

## USB Wi-Fi adapter verification

The dashboard performs a one-time read-only adapter check when it opens. Use **Refresh** to check again; the application does not continuously poll devices. On Windows, the checker reads the built-in `MSFT_NetAdapter` CIM data for the interface name and description, NDIS physical-medium type, and Plug and Play device ID. Wi-Fi media values and a `USB\...` Plug and Play ID are used to identify a USB Wi-Fi interface. If Windows does not expose enough information, the dashboard reports **UNKNOWN**. This requires no additional Python package.

The shareable source tree includes `config/device_policy.example.json` with no approved adapters. Before monitoring, copy it to the local policy path:

```powershell
Copy-Item config/device_policy.example.json config/device_policy.json
```

Then configure the approved adapter identity values locally. The local `config/device_policy.json` is Git-ignored and is not included in shared source releases. For example:

```json
{
  "approved_usb_wifi_adapters": [
    {
      "name": "Copy the adapter's InterfaceDescription",
      "device_id": "USB\\VID_1234&PID_5678\\DEVICE001"
    }
  ]
}
```

Use the following PowerShell command to inspect the values Windows exposes, then copy the exact interface description and/or Plug and Play device ID into the policy:

```powershell
Get-CimInstance -Namespace root/StandardCimv2 -ClassName MSFT_NetAdapter |
  Select-Object InterfaceName, InterfaceDescription, PNPDeviceID, NdisPhysicalMedium
```

Values are matched case-insensitively. If both `name` and `device_id` are set, both must match. Prefer `device_id` because interface names can be changed. Empty values do not approve any adapter. Treat the policy as a local administrator-managed configuration file.

USB adapter verification is an application-level device control. It does not itself provide cryptographic network authentication or guarantee network security; network-side authentication and other controls are still required.

## Network monitoring foundation

Network monitoring is an opt-in metadata collector. Opening the dashboard only lists interfaces; packet capture starts only after **Start Monitoring** is selected and stops with **Stop Monitoring** or logout. The monitor will not silently switch to another interface. It requires an interface that matches the adapter approved by `config/device_policy.json`.

On Windows, Scapy supplies the interface list and Npcap provides packet capture through its WinPcap-compatible API. Npcap is a separately installed prerequisite for optional live packet capture; its installer is not bundled with this source release. Install it through an authorized external source if it is not already available, then use **Refresh Interface** to reload the available interface list. If Npcap, capture permissions, or the approved interface are unavailable, capture reports an error and remains stopped.

For IPv4 packets, the monitor derives timestamp, source and destination IP, protocol, packet length, TCP/UDP ports when available, and TCP flags. It tracks directional five-tuple flow packet counts, total bytes, first/last seen time, duration, and average packet size. Data is kept in memory for the current application session; raw packets and payload contents are not saved or displayed.

Phase 3 only collects and summarizes network metadata; it is not connected to the Phase 4 offline classifier and does not classify live traffic. Interface/provider behavior and packet visibility depend on Windows, Npcap, driver support, and permissions; automated tests use in-memory packets and do not require a live capture device.

## Phase 4: Random Forest IDS baseline

Phase 4 trains a binary Random Forest pipeline with the supplied UNSW-NB15 official training and testing CSVs. The dataset's `label` field is used as provided (`0 = Normal`, `1 = Attack`); its `attack_cat` values are checked against that mapping. `id` and `attack_cat` are excluded from the model inputs to avoid identifier and target leakage. Numeric fields use median imputation; categorical fields use most-frequent imputation and one-hot encoding. The preprocessing is fit only on training data and saved together with the classifier.

Train and evaluate from the project root using the existing virtual environment:

```powershell
.\.venv\Scripts\python.exe -m app.ml.train
.\.venv\Scripts\python.exe -m app.ml.evaluate
.\.venv\Scripts\python.exe -m unittest discover -s tests -v
```

The trained pipeline is saved as `models/securework_ids.joblib`; `models/training_metadata.json` records the dataset files, feature schema, split, configuration, and measured test metrics. A prediction API is available through `app.ml.predict.load_model`, `predict`, and `predict_proba`; it is not connected to live packet capture. The UNSW-NB15 feature-to-live-monitor comparison is documented in [`docs/UNSW_NB15_FEATURE_MAPPING.md`](docs/UNSW_NB15_FEATURE_MAPPING.md).

Phase 3 currently provides packet metadata and a small set of directional flow statistics, not the full UNSW-NB15 flow extractor. Many training inputs (including TTL/window/handshake details, application service fields, and historical connection counts) cannot be produced by it. Inspection found 8,541 test rows with input-feature vectors also present in training; 296 of those rows have a label not observed for that vector in training. The official split is preserved, and this overlap limits test independence. Metrics describe this dataset partition only and are not a claim of real-world detection accuracy or enterprise-grade security.

## Live IDS compatibility safeguards

The dashboard connects the existing packet monitor to a payload-free bidirectional flow aggregator. A flow is keyed by its endpoint pair and protocol, tracks first/last time, directional packet and byte counts, packet rate, directional load, mean packet size, and observed inter-packet timing. Phase 6 additionally retains IPv4 TTL, TCP window, and first observed TCP sequence metadata per direction. It calculates SYN-to-SYN/ACK, SYN/ACK-to-final-ACK, and full observed handshake timing only when every required handshake packet is observed. Partial captures and retransmitted packets remain explicit; unavailable timings are omitted.

The Phase 4 model still expects 42 UNSW-NB15 fields. Only two individual live inputs have verified compatible semantics (`proto` and `is_sm_ips_ports`). Twenty-four values are available only as non-equivalent approximations, including duration, directional counts, byte totals, timing, TTL, TCP window, sequence, and handshake fields. **Live ML predictions are disabled** by a compatibility gate. The GUI shows model status, capture status, completed flows checked, and that detection counts are unavailable. It does not produce fake predictions or alerts. A model result, when the schema is compatible in a future implementation, is a signal rather than proof of compromise; predicted attacks are represented as `SUSPICIOUS` events.

Model loading runs outside the GUI thread. Missing/corrupt models and capture errors are surfaced as status messages; no packet payloads, credentials, or application contents are stored. Start/stop capture uses the existing monitor lifecycle; IDS analysis controls remain disabled until every required field has verified semantics. The Phase 4 model must not be used directly with these flows. A future phase should train and evaluate a separate model on a small, payload-free schema collected by this exact extractor and a held-out capture set. See [`docs/UNSW_NB15_FEATURE_MAPPING.md`](docs/UNSW_NB15_FEATURE_MAPPING.md) for the full field-by-field status. Run the complete test suite with `.\.venv\Scripts\python.exe -m unittest discover -s tests -v`.

## Source-only release boundaries

This repository can be shared as a source-only prototype. It includes source,
tests, documentation, dependency declarations, and the empty USB-policy example
at `config/device_policy.example.json`. It does not include local device policy,
account or database data, logs, datasets, trained-model artifacts, or experiment
outputs. See [`docs/SOURCE_RELEASE_MANIFEST.md`](docs/SOURCE_RELEASE_MANIFEST.md)
for the complete inclusion and exclusion list.

The offline training and evaluation commands require separately obtained,
authorized datasets and any required model artifacts. Their absence from a
source-only checkout is expected.

The target-specific lock was generated with `pip-tools 7.6.2` from the reviewed
exact direct pins, then installed with `--require-hashes` in a fresh Windows x64
CPython 3.14.4 environment. In that environment, `pip check`, the complete
unit-test suite (155 tests, one platform-dependent skip), and
`python -m compileall -q app tests` passed. This validates only the documented
target environment; it does not establish cross-platform reproducibility or
Npcap/live-capture compatibility.

The dashboard reports `Partially verified` after approved USB-adapter checks. System → *Run full verification* runs a 7-item checklist and reports `Fully verified` only while every item passes (see below); that describes the state of this workspace's protections, not a guarantee of device security. Live IDS inference remains
**DISABLED**, selected-storage export remains **BLOCKED**, and pilot readiness
remains **NOT READY**.

## Experimental ML scripts

`app/ml/tune_random_forest.py` and `app/ml/evaluate_tuned_rf.py` are offline experiments. Their scope and evaluation limitations are documented in [`docs/ML_EXPERIMENTS.md`](docs/ML_EXPERIMENTS.md). They do not replace `models/securework_ids.joblib` or change the live IDS compatibility gate.


---

## Centralized platform (server, agent, PostgreSQL, ELK) — added

A server-side platform now complements the desktop prototype. See [`docs/AUDIT.md`](docs/AUDIT.md), [`docs/ARCHITECTURE.md`](docs/ARCHITECTURE.md) and [`docs/TEST_REPORT.md`](docs/TEST_REPORT.md).

**Scope honesty:** the server IDS scores *NSL-KDD-schema flow records* (flow-export / dataset-replay). It is **not** live packet detection; the desktop app's live gate stays disabled. Live connection scans are stored as `unscored`. Application monitoring is alert-only (no blocking). ELK/Docker/PostgreSQL files were not executed in the dev sandbox.

### Quick start (dev, SQLite)
```bash
pip install -r requirements-server.txt
bash scripts/download_nslkdd.sh
python -m backend.ml.nslkdd                 # trains 5 models, saves best to models/
export SECUREWORK_JWT_SECRET=$(python -c "import secrets;print(secrets.token_hex(32))")
python -m backend.cli admin                 # prompts for password
python -m backend.cli agent1 --role agent
uvicorn backend.api:app --port 8000         # console at http://127.0.0.1:8000/ , API docs at /docs
SECUREWORK_AGENT_USER=agent1 SECUREWORK_AGENT_PASSWORD=... python -m agent.agent --once --replay 300
pytest backend/tests
```
Then allowlist your approved applications as admin via `POST /api/applications/allowlist` — until then every running process is reported.

### Production-style stack
```bash
cp deploy/.env.example deploy/.env   # set strong secrets
docker compose --env-file deploy/.env -f deploy/docker-compose.yml up -d
python -m backend.ml.nslkdd           # model must exist in ./models before using detection
```
PostgreSQL DDL: `db/schema.sql`. Kibana: http://127.0.0.1:5601 → create a data view on `securework-events*`. Config via env: `POSTGRES_*` or `SECUREWORK_DATABASE_URL`, `SECUREWORK_JWT_SECRET`, `SECUREWORK_ES_URL`.

## Desktop: live rule-based IDS, secure workspace window, protocol chart

- **Live rule-based IDS** (`app/security/rule_ids.py`): starts automatically when packet monitoring starts and detects port scans, SYN floods and abnormal packet rates from live packet metadata, with a per-rule cooldown to avoid duplicate alerts. It is a heuristic detector, **not** the ML model, whose live inference stays gated (see above). Thresholds are conservative defaults to tune per network. Alerts appear on the dashboard and in `logs/securework_ai.log`.
- **Live packets by protocol** pie chart on the dashboard (TCP/UDP/other, from the same capture).
- **Secure Workspace window** (`app/ui/workspace_window.py`): opens as a separate window after login. It discovers apps installed on the device (Windows registry App Paths/Uninstall keys, read-only; `app/security/app_discovery.py`), shows each with an **Allowed/Blocked** toggle and an **Open** button that works only for allowed apps. Choices are saved to `config/workspace_apps.json` (Git-ignored). Missing or malformed config means no apps allowed (fail closed). It is a launcher, not OS-level isolation: it does not block programs started outside SecureWork AI, and any signed-in user can change the toggles (no separate admin role in the desktop app).
- **Why some dashboard buttons look disabled:** *Start Monitoring* needs a network interface matching the approved USB Wi-Fi adapter in `config/device_policy.json` (the reason is now shown on screen); the *ML analysis* buttons stay disabled by design (feature-compatibility gate). The rule-based IDS has a Pause/Resume button.
- Tested: `tests/test_rule_ids_and_workspace.py` (9 tests) and an offscreen Qt smoke run on Linux. Not tested on Windows with real Npcap capture or real approved apps.


## ML analysis (Random Forest, synthetic-trained) and new interface

- **ML analysis is now enabled** in *Detection → ML analysis*. `app/ml/live_synthetic.py` trains a Random Forest on **synthetic** flow profiles (normal web/DNS/streaming/chat vs port-scan, DoS flood, bulk exfiltration) using only features the live flow aggregator really computes, so it is schema-compatible with live flows (unlike the gated UNSW-NB15 model, which is unchanged). The first click trains it in a few seconds and saves `models/live_synthetic_rf.joblib`; or run `python -m app.ml.live_synthetic`.
- **Read this before trusting it:** the hold-out score (about 100%, 99.9% with noise) only shows the model recovers the synthetic generator. It is **not** evidence of real-world detection accuracy; real attacks and real traffic will differ. Treat its output as an experimental signal alongside the rule-based IDS.
- **New UI:** light (default) and dark themes with a switch in the top bar, remembered between runs (`app/ui/theme.py`); sidebar navigation (Overview, Network, Detection, System); KPI cards, protocol donut, live packets/sec chart, alert feed; app logo (`LogoMark`, also the window icon) and a user badge top-right; redesigned sign-in and workspace windows. Custom-painted widgets live in `app/ui/widgets.py` (no extra dependencies).
- **Workspace apps:** each app shows its real icon, read directly from the program's `.exe` file (`app/security/exe_icon.py`, a read-only PE resource parser that runs nothing; Windows shell icon as fallback, letter tile only if the file has no icon), its name and an on/off switch; click the name to see where it is installed (with a *Show in folder* button). Only apps switched on can be opened.
- Tested: 182 unit tests, plus offscreen Qt rendering on Linux. Not tested on Windows with Npcap capture or real approved apps.


## Alert mode, email alerts, app monitoring and full verification

- **Alert mode:** on an attack (rule-based IDS or ML) a red *ALERT MODE* banner appears on every screen with a **What to do** pop-up (high/critical severity), the window title shows a warning, and the alert is logged and listed in **Alerts → Alert history**. Duplicates are suppressed for 60 s. *Alerts → Preview alert screen* shows it without any detection.
- **Email alerts** (`app/security/alert_email.py`): enter your email and SMTP details in **Alerts**. Each alert is emailed with a plain-language explanation and fix steps (`app/security/remediation.py`). Rate limited (one email per alert kind/source per 10 min, 30 s global) and sent on a background thread. Only non-secret settings are stored (`config/alert_email.json`, Git-ignored); the password is kept in memory for the session or read from `SECUREWORK_SMTP_PASSWORD`. For Gmail use an app password. Verified with a mocked SMTP sender; a real SMTP server was not contacted in testing.
- **Phishing:** SecureWork AI reads network metadata and running programs, not message content, so it **cannot detect phishing**. Alert emails and pop-ups include phishing guidance (do not click, change the password, report it, enable MFA) as general advice only.
- **Apps tab:** the old separate workspace window is now a tab in the main window. Allow/Block apps, see their location and real icons, and turn on **Monitor running apps** to get an alert when an installed app that is not allowed is running (checked every 15 s; system/background processes are ignored on purpose).
- **Full verification** (`app/security/verification.py`, System tab): USB adapter approved, monitoring running, rule IDS active, ML running, at least one app allowed, app monitoring on (6 checks; email is optional and not checked). All must pass; it drops back to *Partially verified* if one stops passing.
- Tested: 237 unit tests (mocked SMTP, offscreen Qt). Not tested on Windows, with a real mail server, or with real packet capture.


## Email alerts are optional and use your own account

Email alerts are off until you set them up in **Alerts**. Pick Gmail, Outlook or Yahoo (server details fill in automatically) or enter your own, then the address to receive alerts. The screen always says exactly which address sends and which receives (*Alerts will be sent from X to Y*), and **Turn email alerts off** clears it. Settings live in `config/alert_email.json`, which is Git-ignored and never contains a password.

## Performance under heavy traffic

Measured on this project's stress harness (synthetic packets, many unique flows, offscreen Qt, one Linux sandbox, GUI 20 ms timer lateness):

| Load | Before | After |
|---|---|---|
| 5,000 pkt/s | analysis kept up with only ~1,500 pkt/s; GUI nearly frozen | all packets processed, 0 dropped, GUI p95 lateness ~3 ms |
| 10,000 pkt/s | ~1,600 pkt/s, GUI frozen for seconds (3 ticks in 8 s) | GUI stays responsive (p95 ~40 ms); analysis lags behind and a bounded queue drops excess instead of freezing |

What changed: O(1) idle-flow expiry (it used to scan every active flow for every packet), a `PacketPipeline` worker so capture only enqueues, batched ML scoring, bounded memory (flow table capped at 100,000, rule-IDS state pruned), refreshing only the visible tab, and grouping/throttling alerts so an attack produces one alert per kind instead of hundreds. Numbers depend on the machine; real Npcap capture on Windows was not measured. Packets skipped under overload are shown on the Overview.


## Fewer, calmer alerts

- **One pop-up at most.** If an alert window is already open, new alerts only bump a counter in it ("N more alerts since this window opened"). Pop-ups appear only for rule-based high/critical alerts; the experimental ML alerts show the red banner only. A checkbox in **Alerts** turns pop-ups off (the banner always stays).
- **ML alerts repeat at most every 5 minutes** per kind, and an attack label needs at least 80% confidence (weaker guesses count as normal), because the model is trained on synthetic data and real traffic is often out of its depth.
- **Discovery chatter is ignored.** Flows to multicast/broadcast addresses (SSDP `239.255.255.250`, mDNS, WS-Discovery) are not scored by the ML and do not feed the traffic-rate rule.


## Website allowlist (Websites tab)

Add the websites your work needs, then switch on **Block websites that are not on this list**. Everything else is refused and never loads (browsers show an error or a "This website is blocked" page); an allowed domain also allows its subdomains. A **Recently blocked** list shows what was stopped.

How it works (`app/security/website_filter.py`): a small filtering proxy runs on `127.0.0.1` inside SecureWork AI and decides by **site name only** (HTTPS is tunnelled, never decrypted or read). On Windows the user's Internet proxy setting is pointed at it (no administrator rights needed). Your original proxy settings are saved first and put back when blocking is turned off, when the app closes, with **Restore my internet settings**, and automatically on the next start after a crash. If something changes the setting while blocking is on, SecureWork AI switches it back and raises an alert.

Honest limits: it is an application-level control, not a firewall. It covers browsers that follow the Windows proxy settings (Edge, Chrome, Firefox with default settings); programs that ignore those settings, or a person who removes the proxy setting faster than it is restored, can get around it. The proxy only listens on loopback, only forwards to ports 80/443/8080/8443, and refuses names that resolve to this PC or link-local addresses. Allowed sites are stored in `config/allowed_websites.json` (Git-ignored). Windows registry/WinINET behaviour was tested with a fake registry only, not on a real Windows machine.

## Packet monitoring: approved USB adapter not matched

"The approved USB adapter was found, but its Scapy interface could not be matched" means Windows knows the adapter but Npcap/Scapy listed no interface that matches it. Fixes in this version: Scapy's interface list is reloaded on every **Refresh Interface** (it used to be cached once), and matching now also uses the adapter's GUID and MAC address, not only its name. The message now prints what it was looking for and what Npcap/Scapy can see. If it still fails: re-plug the adapter and press Refresh Interface; reinstall Npcap (`npcap-1.89.exe`) with *WinPcap API-compatible mode* ticked; run the app from an administrator terminal if capture is denied.

For **testing only**, `config/device_policy.json` may contain `"allow_unapproved_interface_monitoring": true`. Monitoring can then run on any interface you pick; the dashboard says the policy override is on, and it is logged. Leave it `false` (the default) for real use.

</details>
