# Windows device and storage boundaries

Application approval and driver access are separate. The activity ledger uses hashed identifiers. USB serials, interface IDs and MACs can change or be imitated. Use physical inventory and authorized Windows policy for stronger control.

Microsoft documents installation restrictions and removable-media use controls in [Device control in Microsoft Defender for Endpoint](https://learn.microsoft.com/en-us/defender-endpoint/device-control-overview). Organization-managed installation restrictions and Defender device policies require a suitable Windows environment, licensing where applicable, authorized administrators, staged testing and rollback. No Group Policy, endpoint enforcement, driver installation or hardware disabling was performed.

## Storage decision

Selected-storage export remains blocked. The earlier offline workflow takes explicitly supplied in-memory records and the storage validation harness uses disposable test targets. Neither grants authorization to a selected directory. There is no desktop capture-to-export action. The reviewed code checks path identities, link and junction handling, staging, file ownership and integrity for test operations.

Before release an export service would need an authorized destination and reader list, canonical path and stable handle checks through publication, removal/reinsertion detection, safe rollback of partial files, verified digest and controlled cleanup, consent, a leakage review and actor-linked export audit. The Windows symlink creation privilege skip and lack of real removable-media validation prevent such a claim. Do not transfer real monitoring data with the test harness.
