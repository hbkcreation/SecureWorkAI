# Alert Management

Schema v4 adds `intrusion_alerts`, `alert_status_history`, `alert_assignments`, and `alert_notes`. Qualified ML alerts reference their preserved security event. Rule alerts store the actual rule ID and observed endpoints/description directly, with a nullable event reference because the legacy flow fields are unavailable. Duplicate writes for the same flow/prediction/method return the existing event; rule alerts correlate on rule/source/target per minute. Alert status history and investigator notes do not rewrite event evidence.

Statuses are `new`, `acknowledged`, `investigation`, `resolved`, and `false_positive`. Supported transitions are new → acknowledged/investigation/false_positive; acknowledged → investigation/resolved/false_positive; investigation → acknowledged/resolved/false_positive. Terminal statuses cannot be reopened. Resolution and false-positive actions require a nonempty reason. Assignment only accepts active users; assignment changes are separately recorded.

`SecurityOperationsService` checks current identity session permissions at each service boundary. Alert browsing requires `alerts.view`; acknowledgment, assignment, investigation, resolution, and false-positive actions have separate permissions. Audit rows are written in the same transaction as lifecycle mutations. SQLite foreign keys preserve linked evidence; delete/update is not offered by the service.

Rule alerts remain shown by the existing in-memory rule dashboard. Their source/target are real rule outputs, but the current alert callback does not expose all required historical event measurements; D60-D does not synthesize those measurements into a database evidence row.

