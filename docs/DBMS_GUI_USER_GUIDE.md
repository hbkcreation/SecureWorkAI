# Database page

Sign in with a database account. Choose Database in the dashboard, then a section in the first list. The available sections depend on your role. Standard and legacy accounts have no database console. Sign out when finished. Expired access requires a new login.

Use Tab to move between controls and Enter in the search box to run a substring search. Filters accept exact values and inclusive UTC dates in YYYY-MM-DD format. Clear the fields to reset a filter. Refresh starts at page one. Previous and Next move by 50 rows. Select a row to see full values below the adjustable splitter. Empty results differ from a failed operation. Wait for Working to clear before changing sections.

- Overview shows live totals, configured cleanup, integrity and verified backup information. Health checks foreign keys. Refresh after changes.
- Users shows roles and account state. Authentication lists sign-in outcomes. Roles lists effective grants. Sessions shows activity and revocation.
- Devices shows inventory and application trust. Match device IDs in Device activity and Decisions. Policies governs application decisions only.
- Monitoring shows individual capture sessions, failures and drops. Copy a monitoring ID into Flows filters for session metadata, endpoint, port, protocol, packets and bytes.
- Events supports category, severity, rule, method, address and source. Alerts shows current status. Responders lists authorized user IDs. Alert history combines assignments, transitions and notes.
- Notifications shows delivery attempts and retries for correlated alerts. Use Email settings to open Alerts. Choose a provider, connection settings and minimum severity, save or turn off. Send test email requests actual delivery in normal use. SMTP acceptance does not establish receipt.
- Audit filters actor ID, action, object type and ID, outcome and dates. A local OS administrator can change audit files.
- Backups shows managed copies. Retention shows the active policy. Maintenance log shows outcomes. See DBMS_ADMINISTRATOR_GUIDE.md.

Use the operation list and Run for the selected record. Review the confirmation before committing. If access expires or storage becomes unavailable, refresh after signing in again or checking the storage path.
