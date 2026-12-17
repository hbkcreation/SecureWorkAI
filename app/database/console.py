"""Fixed read projections for the desktop console. No caller-provided SQL."""
from dataclasses import asdict
from datetime import date
import sqlite3

from app.database.administration import Administration, _require, _settings, _log, now
from app.database.manager import database_connection, _table_names, DatabaseError
from app.security.identity import AuthorizationError
from app.security.device_management import DeviceManagementService
from app.security.security_operations import SecurityOperationsService

HEALTH = "database.health.view"
ADMIN = "database.maintenance"
SESSION = """SELECT s.session_id,u.username,
    CASE WHEN s.revoked_at_utc IS NOT NULL THEN 'revoked'
    WHEN u.status!='active' OR s.user_session_version!=u.session_version
    OR julianday('now')>=julianday(s.expires_at_utc)
    OR julianday('now')-julianday(s.created_at_utc)>=:life
    OR julianday('now')-julianday(s.last_activity_at_utc)>=:idle THEN 'expired'
    ELSE 'active' END AS status,s.created_at_utc,s.last_activity_at_utc,s.expires_at_utc,s.revoked_at_utc
    FROM sessions s JOIN users u USING(user_id)"""
# permission, projection, selectable filters, UTC column
VIEWS = {
    "Overview": (HEALTH, "", "", ""),
    "Users": ("users.manage", """SELECT user_id,username,status,group_concat(role_key) roles,
        created_at_utc,last_login_at_utc FROM users LEFT JOIN user_roles USING(user_id)
        LEFT JOIN roles USING(role_id) GROUP BY user_id""", "username status roles", ""),
    "Authentication": ("users.manage", "SELECT * FROM authentication_history", "normalized_username outcome", "occurred_at_utc"),
    "Roles": ("roles.manage", """SELECT role_key,permission_key,p.description FROM roles
        JOIN role_permissions USING(role_id) JOIN permissions p USING(permission_id)""", "role_key permission_key", ""),
    "Sessions": ("users.manage", SESSION, "username status", "created_at_utc"),
    "Devices": ("devices.view", "SELECT * FROM devices", "display_name classification trust_status restriction_status", "last_seen_at_utc"),
    "Device activity": ("devices.view", "SELECT * FROM device_activity", "device_id activity_type", "occurred_at_utc"),
    "Policies": ("device_policies.manage", "SELECT * FROM device_policies", "policy_key decision", ""),
    "Decisions": ("devices.view", "SELECT * FROM device_policy_decisions", "device_id result", "decided_at_utc"),
    "Monitoring": ("network_metadata.view", "SELECT * FROM monitoring_sessions", "status monitoring_session_id", "started_at_utc"),
    "Flows": ("network_metadata.view", "SELECT * FROM network_flows", "protocol IP port monitoring_session_id", "first_seen_at_utc"),
    "Events": ("events.view", "SELECT * FROM security_events", "severity category event_source detection_method rule_id IP", "timestamp"),
    "Alerts": ("alerts.view", "SELECT * FROM intrusion_alerts", "status severity assigned_to rule_id", "updated_at_utc"),
    "Responders": ("alerts.assign", """SELECT DISTINCT user_id,username FROM users JOIN user_roles USING(user_id)
        JOIN role_permissions USING(role_id) JOIN permissions USING(permission_id)
        WHERE status='active' AND permission_key='alerts.investigate'""", "username", ""),
    "Alert history": ("alerts.view", """SELECT alert_id,occurred_at_utc,actor_user_id,'status' action,new_status value,reason
        FROM alert_status_history UNION ALL SELECT alert_id,occurred_at_utc,actor_user_id,'assigned',assigned_to,NULL
        FROM alert_assignments UNION ALL SELECT alert_id,occurred_at_utc,actor_user_id,'note',note,NULL FROM alert_notes""",
                      "alert_id action", "occurred_at_utc"),
    "Notifications": ("alerts.view", """SELECT notification_id,alert_id,channel,delivery_status,attempt_count,
        max(0,attempt_count-1) retries,diagnostic_code,requested_at_utc,attempted_at_utc FROM alert_notifications""",
                      "alert_id delivery_status", "requested_at_utc"),
    "Audit": ("audit.view", "SELECT * FROM audit_records", "actor_user_id action object_type object_id outcome", "occurred_at_utc"),
    "Backups": ("database.backup.create", "", "", ""),
    "Retention": ("database.retention.preview", "", "", ""),
    "Maintenance log": (ADMIN, "SELECT * FROM maintenance_history", "operation outcome", "occurred_at_utc"),
    "Health": (HEALTH, "", "", ""),
}


class Console:
    def __init__(self, identity, actor):
        self.identity, self.actor = identity, actor
        self.admin = Administration(identity)
        self.path = identity.database_path
        self.devices = DeviceManagementService(self.path, identity)
        self.ops = SecurityOperationsService(self.path, identity)

    def permissions(self):
        self.identity.require_permission(self.actor, "dashboard.view")
        with database_connection(self.path) as db:
            return {r[0] for r in db.execute("""SELECT permission_key FROM user_roles JOIN role_permissions
                USING(role_id) JOIN permissions USING(permission_id) WHERE user_id=?""", (self.actor.user_id,))}

    def read(self, view, filters=None, offset=0):
        permission, sql, fields, stamp = VIEWS[view]
        self.identity.require_permission(self.actor, permission)
        if type(offset) is not int or offset < 0:
            raise ValueError("Invalid page")
        filters = filters or {}
        query = filters.get("search", "").casefold()
        if view == "Backups":
            rows = []
            for b in self.admin.backups(self.actor, query):
                row = asdict(b)
                row.pop("path")
                rows.append(row)
            return rows[offset:offset+51]
        if view in ("Overview", "Health"):
            result = self.admin.manager.health_details()
        with database_connection(self.path) as db, db:
            db.execute("BEGIN")
            _require(self.identity, db, self.actor, permission)
            params = dict(life=self.identity.maximum_lifetime.total_seconds()/86400,
                          idle=self.identity.inactivity_timeout.total_seconds()/86400, offset=offset)
            if not sql:
                if view == "Retention":
                    result = _settings(db)
                else:
                    if not result["available"]:
                        raise DatabaseError("Health check failed.")
                    result.pop("record_counts")
                    result["backup_bytes"] = sum(b.size_bytes for b in self.admin.manager.list_backups(verify=False))
                    cfg = _settings(db)
                    result.update({k: v for k, v in cfg.items() if k not in ("id", "retention_days")})
                    result["retention_targets"] = len(cfg["retention_days"])
                    result["active_users"] = db.execute("SELECT count(*) FROM users WHERE status='active'").fetchone()[0]
                    result["active_sessions"] = db.execute(
                        f"SELECT count(*) FROM ({SESSION}) WHERE status='active'", params).fetchone()[0]
                    if view == "Overview":
                        for name in sorted(_table_names(db)):
                            if name.isidentifier():
                                result[name] = db.execute(f'SELECT count(*) FROM "{name}"').fetchone()[0]
                    else:
                        result["foreign_key_violations"] = len(db.execute("PRAGMA foreign_key_check").fetchall())
                return [dict(metric=k, value=v) for k,v in result.items() if query in k.lower()]
            conditions = []
            for key, value in filters.items():
                if not value:
                    continue
                if key == "search":
                    columns = db.execute(f"SELECT * FROM ({sql}) LIMIT 0", params).description
                    conditions.append("("+" OR ".join(f'instr(lower("{c[0]}"),:search)' for c in columns)+")")
                    params[key] = query
                elif key in ("from_day", "to_day") and stamp:
                    op = ">=" if key == "from_day" else "<="
                    conditions.append(f"date({stamp}) {op} :{key}")
                    params[key] = date.fromisoformat(value).isoformat()
                elif key in fields.split():
                    cols = {"IP": ("source_ip","destination_ip"), "port": ("source_port","destination_port")}.get(key, (key,))
                    conditions.append("("+" OR ".join(f"CAST({c} AS TEXT)=:{key} COLLATE NOCASE" for c in cols)+")")
                    params[key] = value
                else:
                    raise ValueError("Invalid filter")
            where = " WHERE "+" AND ".join(conditions) if conditions else ""
            order = f"{stamp} DESC,1 DESC" if stamp else "1,2"
            db.row_factory = sqlite3.Row
            return [dict(row) for row in db.execute(
                f"SELECT * FROM ({sql}){where} ORDER BY {order} LIMIT 51 OFFSET :offset", params)]

    def revoke(self, session_id, password):
        self.identity.require_permission(self.actor, "users.manage")
        if not self.identity.reauthenticate(self.actor, password):
            raise AuthorizationError("Reauthentication failed.")
        with database_connection(self.path) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _require(self.identity, db, self.actor, "users.manage", True)
            current = self.identity._session_row(db, self.actor)
            if current[0] == session_id:
                raise ValueError("Use Sign out for the current session.")
            if not db.execute("UPDATE sessions SET revoked_at_utc=? WHERE session_id=? AND revoked_at_utc IS NULL",
                              (now().isoformat(),session_id)).rowcount:
                raise ValueError("Session unavailable")
            _log(db, self.actor, "session_revoke", session_id=session_id)
