# D60-F verified

Replaced the original synchronous event browser with a role-aware Database page. All 14 functional areas are represented by 21 selectable views. The Console service supplies fixed queries, permission checks, filtering and pagination. A single background job per panel performs reads and mutations. Shutdown waits for it. The existing Alerts form now supports severity preferences and authorized configuration. Role administration manages memberships of fixed system roles. No SQL editor or restore button is provided.

Focused tests passed 28/28. Full discovery ran 299 tests in 80.246 seconds with 298 passes, one existing privilege skip and no failures or errors. Offscreen tests exercised navigation of every view, empty and error states, permissions, revocation, confirmation, real backup and shutdown. Not every possible form combination was exercised. See the GUI user and administrator guides.
