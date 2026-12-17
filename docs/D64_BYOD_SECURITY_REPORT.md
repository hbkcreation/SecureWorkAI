# D64 application controls

The earlier standard workspace grant allowed editing as well as launching. A JSON-only list and executable name search made approval ambiguous. The authenticated desktop now requires workspace.manage plus users.manage to edit. It binds administrator approval to both a case-normalized path digest and a SHA-256 content digest. Launch requires a matching current entry and last approval record. An existing unpinned entry needs removal and reapproval. Revocation and session expiry are checked at the service boundary. Failure or denial can be reviewed in Audit. A missing approval record after retention requires renewed approval.

USB observations feed the existing identifier-hashing inventory. The desktop capture worker now requires a newly checked approved interface, no testing override, known PnP identifier, connected network-adapter record, explicit trusted and unrestricted status, and current policy allow. Register first and have an administrator review the adapter under Devices. A missing, unknown, conflicting or disconnected device prevents new desktop capture. Discovery and data-only test services remain distinct from the authenticated capture entry point. Hardware changes during capture still depend on driver and refresh behavior.

The 46 focused tests include authorized and unauthorized launch, real local executable start in the existing process test, mocked session launch, changed files, invalid paths, disconnect, logout, role checks and temporary storage validation. See WORKSPACE_SECURITY_ARCHITECTURE.md and WINDOWS_DEVICE_CONTROL_LIMITATIONS.md. All tests used disposable fixtures, with no changes to Windows enforcement.

Discovery ran 316 in 98.068 seconds. 315 passed with one existing symlink privilege skip.
