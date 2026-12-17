# SecureWork AI 1.0.66 for Windows x64

Use an ordinary Windows 11 x64 account. Check the separate release digests first. This is an unsigned academic evaluation build. Use only on an authorized machine. Do not bypass endpoint or publisher policies. No Npcap, model binaries or datasets are included.

## Choose one installation

- Extract all files in SecureWork_AI_Windows.zip to a new, private local directory. Run SecureWork_AI.exe from PowerShell.
- Alternatively run SecureWork_AI_Setup.exe from PowerShell. Type INSTALL for the fixed per-user location under LocalAppData/Programs/SecureWork AI. Type YES for a desktop shortcut if desired. Launch SecureWork AI from Start. To remove it, close all processes and rerun the same setup program, then type UNINSTALL. It removes matching files and shortcuts, preserving changed files and private application data. Do not install over an existing folder.
- A source installation uses INSTALLATION_GUIDE.md with a Python 3.14 x64 environment.

For a new Windows binary installation type SETUP in the first-run console. Choose an administrator username and a unique password of at least 12 characters. Do not provision over missing data from an earlier installation. On subsequent launches the login screen opens. The application uses %LOCALAPPDATA%/SecureWorkAI/Desktop for private data, config, logs, models and dataset. The binary distribution and installer share this location. They never import accounts from the source checkout.

For an isolated smoke check use SecureWork_AI.exe --verify or SecureWork_AI_Setup.exe --verify in PowerShell. Each runs against temporary data. The setup test also uses temporary shortcut locations. Use --setup for explicit first-run provisioning, --upgrade only for a reviewed existing private schema and --recover only for controlled offline recovery. See the accompanying guides. Keep this application directory private. Attach only original owner assets as described in ML_DATASET_DOCUMENTATION.md with the Windows private root as parent.

The package contains a private CPython 3.14 runtime and selected dependencies from the tested lock. It requires Windows .NET Framework 4.x with compression support, Windows Script Host for shortcut creation and the standard Windows runtime libraries. License and notice files from installed distributions are retained where present. This local build has no redistribution clearance assessment or code signing. Startup was tested on the development host in disposable installations. Validate separately on target hardware before rollout.

## USB Wi-Fi approval in the portable app

The local portable Wi-Fi fix requires the Windows interface GUID to match when one is available. A virtual adapter can share a physical adapter's MAC address. A shared address alone cannot override a different GUID. Ambiguous matches leave all interfaces unapproved. The original 1.0.66 archives and installer predate this fix.

1. Use the SecureWork AI (Portable) shortcut and sign in as an administrator. The portable app reads %LOCALAPPDATA%\SecureWorkAI\Desktop\config\device_policy.json on each check. The source checkout has separate settings. The private policy stays outside the distribution.
2. In System, press Refresh and check the USB adapter description. If no adapter is configured, an administrator must approve the specific USB device in the per-user policy. The approved_usb_wifi_adapters array should identify the adapter by its exact Windows PnP device_id and name (interface description). Never use the testing override to resolve an approval problem.
3. Open Network. APPROVED identifies the hardware allowed by the local file. Check the separate trust and restriction values. In the updated portable build, an administrator can select Trust adapter for an approved, connected USB adapter. Review the interface, device number and model, then confirm only if all three are correct. The app rechecks the exact device ID, interface GUID, administrator session and current policies. On success it records trusted and unrestricted together without starting capture. If both values are already set, the button is hidden. If the app was running during the update, fully close it and reopen it using the portable shortcut first.
4. To review a block or restriction, open Database and inspect Devices, Policies and Decisions. Use System > Refresh after a manual change.
5. Open Network and press Refresh Interface. Only the intended physical adapter should show APPROVED. This does not start monitoring. If the PnP identifier changes after a hardware change, review the device again before updating its approval.
