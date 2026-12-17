"""Authorized event, alert, notification and audit operations for the desktop database."""
from __future__ import annotations

from datetime import datetime, timezone
import json
import hashlib
import sqlite3
from pathlib import Path
from typing import Any

from app.database.manager import database_connection, initialize_database
from app.security.identity import AuthorizationError, IdentitySession, IdentityService
from app.security.test_isolation import assert_safe_in_tests


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _page(limit: int, offset: int) -> None:
    if isinstance(limit, bool) or not isinstance(limit, int) or not 1 <= limit <= 500:
        raise ValueError("limit must be between 1 and 500")
    if isinstance(offset, bool) or not isinstance(offset, int) or offset < 0:
        raise ValueError("offset must be nonnegative")


class SecurityOperationsService:
    """Service boundary for immutable event evidence and authorized alert work."""
    TRANSITIONS = {"new": {"acknowledged", "investigation", "false_positive"},
                   "acknowledged": {"investigation", "resolved", "false_positive"},
                   "investigation": {"resolved", "false_positive", "acknowledged"},
                   "resolved": set(), "false_positive": set()}

    def __init__(self, database_path: str | Path, identity: IdentityService):
        self.database_path = assert_safe_in_tests(database_path, purpose="security operations database")
        self.identity = identity
        if self.database_path != identity.database_path:
            raise AuthorizationError("Database mismatch.")

    def _auth(self, actor: IdentitySession, permission: str) -> None:
        self.identity.require_permission(actor, permission)

    def save_notification_settings(self, actor, config, path):
        from app.security.alert_email import save_config, is_configured
        self._auth(actor, "notifications.manage")
        self._auth(actor, "email_alerts.manage")
        if Path(path).name != "alert_email.json" or (config.recipient and not is_configured(config)):
            raise ValueError("Invalid configuration")
        save_config(config, path)
        with database_connection(self.database_path) as db, db:
            self._audit(db, actor.user_id, "notifications.configure", "email", None, "success")

    def search_events(self, actor: IdentitySession, *, start: str | None = None, end: str | None = None,
                      severity: str | None = None, category: str | None = None,
                      query: str = "", limit: int = 100, offset: int = 0) -> tuple[dict[str, Any], ...]:
        self._auth(actor, "events.view"); _page(limit, offset)
        clauses, params = [], []
        if start is not None: clauses.append("timestamp >= ?"); params.append(start)
        if end is not None: clauses.append("timestamp <= ?"); params.append(end)
        if severity is not None: clauses.append("severity = ?"); params.append(severity)
        if category is not None: clauses.append("category = ?"); params.append(category)
        if query:
            clauses.append("(message LIKE ? OR prediction LIKE ? OR rule_id LIKE ? OR source_ip LIKE ? OR destination_ip LIKE ? OR flow_id LIKE ?)")
            params.extend([f"%{query}%"] * 6)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with database_connection(self.database_path) as db:
            rows = db.execute("SELECT id,event_uid,timestamp,category,severity,event_source,rule_id,detection_method,prediction,attack_probability,source_ip,destination_ip,source_port,destination_port,protocol,flow_duration,packet_count,byte_count,flow_id,message,device_id,monitoring_session_id,network_flow_id FROM security_events" + where + " ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?", (*params, limit, offset)).fetchall()
        keys = ("id","event_uid","timestamp","category","severity","source","rule_id","detection_method","prediction","confidence","source_ip","destination_ip","source_port","destination_port","protocol","flow_duration","packet_count","byte_count","flow_id","description","device_id","monitoring_session_id","network_flow_id")
        return tuple(dict(zip(keys, row)) for row in rows)

    def event_statistics(self, actor: IdentitySession) -> dict[str, Any]:
        self._auth(actor, "events.view")
        with database_connection(self.database_path) as db:
            total = db.execute("SELECT count(*) FROM security_events").fetchone()[0]
            severity = dict(db.execute("SELECT lower(severity),count(*) FROM security_events GROUP BY lower(severity)"))
            categories = dict(db.execute("SELECT category,count(*) FROM security_events GROUP BY category"))
        return {"total": total, "severity": severity, "categories": categories}

    def create_rule_alert(self, rule_id: str, severity: str, title: str, description: str,
                          source_address: str, target_address: str, detected_at: float) -> int | None:
        """Persist a real rule output without inventing flow measurements."""
        from datetime import datetime, timezone
        import ipaddress
        allowed = {"PORT_SCAN", "SYN_FLOOD", "HIGH_RATE"}
        if rule_id not in allowed or severity.lower() not in {"low", "medium", "high", "critical"}:
            raise ValueError("unsupported rule alert")
        if not all(isinstance(x, str) and 0 < len(x) <= 500 for x in (title, description)):
            raise ValueError("invalid rule alert description")
        try:
            src, dst = str(ipaddress.ip_address(source_address)), str(ipaddress.ip_address(target_address))
            timestamp = datetime.fromtimestamp(float(detected_at), timezone.utc).isoformat(timespec="milliseconds")
        except (ValueError, TypeError, OverflowError, OSError) as exc:
            raise ValueError("invalid rule alert endpoints or timestamp") from exc
        # Same source/target/rule inside a minute maps to one correlated alert.
        bucket = int(float(detected_at) // 60)
        digest = hashlib.sha256(f"{rule_id}|{src}|{dst}|{bucket}".encode()).hexdigest()
        now = _now()
        with database_connection(self.database_path) as db, db:
            cur = db.execute("""INSERT OR IGNORE INTO intrusion_alerts(event_id,dedupe_key,source_type,rule_id,
                severity,title,description,status,created_at_utc,updated_at_utc,source_ip,destination_ip)
                VALUES(NULL,?,'rule',?,?,?,?, 'new',?,?,?,?)""",
                (f"rule:{digest}", rule_id, severity.lower(), title.strip()[:200], description.strip()[:500], timestamp, now, src, dst))
            if not cur.rowcount:
                return None
            alert_id = int(cur.lastrowid)
            db.execute("INSERT INTO alert_status_history(alert_id,new_status,occurred_at_utc,reason) VALUES(?,'new',?,?)",
                       (alert_id, now, "rule detection"))
            self._audit(db, None, "alert.detected", "alert", str(alert_id), "success", {"rule_id": rule_id})
            return alert_id

    def create_alert(self, actor: IdentitySession, event_id: int, title: str, severity: str) -> int:
        self._auth(actor, "alerts.investigate")
        if severity not in {"low","medium","high","critical"} or not title.strip() or len(title)>200: raise ValueError("invalid alert fields")
        now = _now()
        with database_connection(self.database_path) as db, db:
            cur = db.execute("INSERT INTO intrusion_alerts(event_id,dedupe_key,severity,title,created_at_utc,updated_at_utc) VALUES(?,?,?,?,?,?)", (event_id,f"manual:{event_id}:{title.strip().casefold()}",severity,title.strip(),now,now))
            db.execute("INSERT INTO alert_status_history(alert_id,new_status,actor_user_id,occurred_at_utc) VALUES(?,'new',?,?)", (cur.lastrowid,actor.user_id,now))
            self._audit(db, actor.user_id, "alert.create", "alert", str(cur.lastrowid), "success")
            return int(cur.lastrowid)

    def list_alerts(self, actor: IdentitySession, *, status: str | None = None, severity: str | None = None, limit: int = 100, offset: int = 0):
        self._auth(actor,"alerts.view"); _page(limit,offset)
        clauses,params=[],[]
        if status: clauses.append("a.status=?"); params.append(status)
        if severity: clauses.append("a.severity=?"); params.append(severity)
        where=" WHERE "+" AND ".join(clauses) if clauses else ""
        with database_connection(self.database_path) as db:
            return tuple(dict(zip(("alert_id","event_id","severity","title","status","assigned_to","created_at_utc","updated_at_utc","resolution_reason","source_type","rule_id","notification_status"),r)) for r in db.execute("""SELECT a.alert_id,a.event_id,a.severity,a.title,a.status,a.assigned_to,a.created_at_utc,a.updated_at_utc,a.resolution_reason,a.source_type,a.rule_id,
                (SELECT n.delivery_status FROM alert_notifications n WHERE n.alert_id=a.alert_id ORDER BY n.notification_id DESC LIMIT 1)
                FROM intrusion_alerts a"""+where+" ORDER BY a.created_at_utc DESC,a.alert_id DESC LIMIT ? OFFSET ?",(*params,limit,offset)))

    def alert_statistics(self, actor: IdentitySession) -> dict[str, int]:
        self._auth(actor, "alerts.view")
        with database_connection(self.database_path) as db:
            counts = dict(db.execute("SELECT status,count(*) FROM intrusion_alerts GROUP BY status"))
            critical = db.execute("SELECT count(*) FROM intrusion_alerts WHERE severity='critical' AND status IN ('new','acknowledged','investigation')").fetchone()[0]
        result = {key: int(counts.get(key, 0)) for key in ("new", "acknowledged", "investigation", "resolved", "false_positive")}
        result["critical"] = int(critical)
        return result

    def transition_alert(self, actor: IdentitySession, alert_id: int, status: str, reason: str = "") -> None:
        permission={"acknowledged":"alerts.acknowledge","investigation":"alerts.investigate","resolved":"alerts.resolve","false_positive":"alerts.false_positive"}.get(status)
        if permission is None: raise ValueError("unsupported alert status")
        self._auth(actor,permission)
        if not isinstance(reason,str) or len(reason)>4000: raise ValueError("Invalid reason")
        if status in {"resolved","false_positive"} and not reason.strip(): raise ValueError("resolution reason is required")
        with database_connection(self.database_path) as db, db:
            row=db.execute("SELECT status FROM intrusion_alerts WHERE alert_id=?",(alert_id,)).fetchone()
            if row is None: raise ValueError("alert not found")
            old=row[0]
            if status not in self.TRANSITIONS[old]: raise ValueError(f"invalid alert transition: {old} to {status}")
            now=_now(); db.execute("UPDATE intrusion_alerts SET status=?,updated_at_utc=?,resolution_reason=? WHERE alert_id=?",(status,now,reason.strip() or None,alert_id))
            db.execute("INSERT INTO alert_status_history(alert_id,old_status,new_status,actor_user_id,occurred_at_utc,reason) VALUES(?,?,?,?,?,?)",(alert_id,old,status,actor.user_id,now,reason.strip() or None))
            self._audit(db,actor.user_id,"alert.status.change","alert",str(alert_id),"success")

    def assign_alert(self, actor: IdentitySession, alert_id: int, assignee: int | None) -> None:
        self._auth(actor,"alerts.assign"); now=_now()
        with database_connection(self.database_path) as db, db:
            if assignee is not None and db.execute("SELECT 1 FROM users JOIN user_roles USING(user_id) JOIN role_permissions USING(role_id) JOIN permissions USING(permission_id) WHERE user_id=? AND status='active' AND permission_key='alerts.investigate'",(assignee,)).fetchone() is None: raise ValueError("assignee must be an active user")
            db.execute("UPDATE intrusion_alerts SET assigned_to=?,updated_at_utc=? WHERE alert_id=?",(assignee,now,alert_id))
            if db.execute("SELECT changes()").fetchone()[0] != 1: raise ValueError("alert not found")
            db.execute("INSERT INTO alert_assignments(alert_id,assigned_to,actor_user_id,occurred_at_utc) VALUES(?,?,?,?)",(alert_id,assignee,actor.user_id,now))
            self._audit(db,actor.user_id,"alert.assign","alert",str(alert_id),"success")

    def add_note(self, actor: IdentitySession, alert_id: int, note: str) -> int:
        self._auth(actor,"alerts.investigate")
        if not isinstance(note,str) or not note.strip() or len(note)>4000: raise ValueError("note must contain 1-4000 characters")
        with database_connection(self.database_path) as db, db:
            cur=db.execute("INSERT INTO alert_notes(alert_id,actor_user_id,occurred_at_utc,note) VALUES(?,?,?,?)",(alert_id,actor.user_id,_now(),note.strip()))
            self._audit(db,actor.user_id,"alert.note.add","alert",str(alert_id),"success")
            return int(cur.lastrowid)

    def alert_history(self, actor: IdentitySession, alert_id: int):
        self._auth(actor,"alerts.view")
        with database_connection(self.database_path) as db:
            return {"status":tuple(db.execute("SELECT old_status,new_status,actor_user_id,occurred_at_utc,reason FROM alert_status_history WHERE alert_id=? ORDER BY history_id",(alert_id,))),"assignments":tuple(db.execute("SELECT assigned_to,actor_user_id,occurred_at_utc FROM alert_assignments WHERE alert_id=? ORDER BY assignment_id",(alert_id,))),"notes":tuple(db.execute("SELECT actor_user_id,occurred_at_utc,note FROM alert_notes WHERE alert_id=? ORDER BY note_id",(alert_id,)))}

    def record_notification(self, alert_id: int, channel: str, status: str, dedupe_key: str, diagnostic_code: str | None = None, attempt_count: int = 0) -> int | None:
        if channel not in {"email","in_app"} or status not in {"queued","attempted","accepted","confirmed","failed","skipped"}: raise ValueError("invalid notification state")
        if isinstance(attempt_count, bool) or not isinstance(attempt_count, int) or not 0 <= attempt_count <= 3: raise ValueError("attempt_count must be between 0 and 3")
        with database_connection(self.database_path) as db, db:
            now = _now()
            db.execute("BEGIN IMMEDIATE")
            existing = db.execute("SELECT notification_id,alert_id,channel,delivery_status,attempt_count FROM alert_notifications WHERE dedupe_key=?", (dedupe_key,)).fetchone()
            if existing and (existing[1:3] != (alert_id,channel) or existing[3] in ("confirmed","accepted")
                             or attempt_count < existing[4]):
                return None
            if diagnostic_code and diagnostic_code not in {"TimeoutError","OSError","SMTPAuthenticationError","SMTPException","ConnectionError"}:
                diagnostic_code = "provider_error"
            cur=db.execute("""INSERT INTO alert_notifications(alert_id,channel,requested_at_utc,attempted_at_utc,delivery_status,attempt_count,diagnostic_code,dedupe_key)
                VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(dedupe_key) DO UPDATE SET
                attempted_at_utc=coalesce(excluded.attempted_at_utc,alert_notifications.attempted_at_utc),
                delivery_status=excluded.delivery_status,attempt_count=max(alert_notifications.attempt_count,excluded.attempt_count),
                diagnostic_code=excluded.diagnostic_code""",(alert_id,channel,now,now if status in {"attempted","accepted","confirmed","failed"} else None,status,attempt_count,diagnostic_code,dedupe_key))
            return None if existing else int(cur.lastrowid)

    def record_rule_email_delivery(self, alert, status: str, attempts: int, diagnostic_code: str | None = None) -> int | None:
        if alert.origin != "rule" or alert.kind not in {"PORT_SCAN", "SYN_FLOOD", "HIGH_RATE"} or not alert.source or not alert.target:
            return None
        try:
            import ipaddress
            import math
            src, dst = str(ipaddress.ip_address(alert.source)), str(ipaddress.ip_address(alert.target))
            stamp = float(alert.timestamp)
            if not math.isfinite(stamp): return None
        except (ValueError, TypeError, OverflowError):
            return None
        digest = hashlib.sha256(f"{alert.kind}|{src}|{dst}|{int(stamp // 60)}".encode()).hexdigest()
        with database_connection(self.database_path) as db:
            row = db.execute("SELECT alert_id FROM intrusion_alerts WHERE dedupe_key=?", (f"rule:{digest}",)).fetchone()
        if row is None:
            return None
        return self.record_notification(int(row[0]), "email", status, f"alert:{row[0]}:email", diagnostic_code, attempts)

    def search_audit(self, actor: IdentitySession, *, action: str | None = None, object_type: str | None = None, outcome: str | None = None, limit: int = 100, offset: int = 0):
        self._auth(actor,"audit.view"); _page(limit,offset)
        clauses,params=[],[]
        for col,val in (("action",action),("object_type",object_type),("outcome",outcome)):
            if val is not None: clauses.append(f"{col}=?"); params.append(val)
        where=" WHERE "+" AND ".join(clauses) if clauses else ""
        with database_connection(self.database_path) as db:
            return tuple(db.execute("SELECT audit_id,occurred_at_utc,actor_user_id,action,object_type,object_id,outcome,details_json FROM audit_records"+where+" ORDER BY occurred_at_utc DESC,audit_id DESC LIMIT ? OFFSET ?",(*params,limit,offset)))

    @staticmethod
    def _audit(db: sqlite3.Connection, actor: int | None, action: str, obj: str, oid: str | None, outcome: str, details: dict | None = None):
        safe=json.dumps(details or {},sort_keys=True,separators=(",",":"))
        db.execute("INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,object_id,outcome,details_json) VALUES(?,?,?,?,?,?,?)",(_now(),actor,action,obj,oid,outcome,safe))
