"""A single explicit, locally authenticated share. Never share event contents."""

import sqlite3
from contextlib import closing


def snapshot(path, username, password):
    from app.database.manager import CURRENT_SCHEMA_VERSION
    from app.security.identity import IdentityService

    service = IdentityService(path)
    if service.auth_source() != "database":
        raise PermissionError()
    uri = path.resolve().as_uri() + "?mode=ro"
    with closing(sqlite3.connect(uri, uri=True)) as db:
        if db.execute("PRAGMA user_version").fetchone()[0] != CURRENT_SCHEMA_VERSION:
            raise PermissionError()
    session = service.login(username, password).session
    if not session:
        raise PermissionError()
    try:
        for perm in ("alerts.view", "network_metadata.view"):
            service.require_permission(session, perm)
        with closing(sqlite3.connect(uri, uri=True)) as db:
            metrics = db.execute("""SELECT packet_count,flow_count,dropped_flow_count FROM monitoring_sessions
                ORDER BY started_at_utc DESC LIMIT 1""").fetchone() or (0, 0, 0)
            counts = dict(
                db.execute("""SELECT severity,count(*) FROM intrusion_alerts WHERE source_type='rule'
                AND status NOT IN ('resolved','false_positive') GROUP BY severity""")
            )
            return {
                **{k: str(v) for k, v in zip(("packets", "flows", "drops"), metrics)},
                **{
                    k: str(counts.get(k, 0))
                    for k in ("low", "medium", "high", "critical")
                },
            }
    finally:
        service.logout(session)
