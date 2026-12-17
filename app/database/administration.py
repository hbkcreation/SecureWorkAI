"""Desktop maintenance. Public operations authenticate against the same database."""
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import sqlite3
import threading

from app.database.manager import DatabaseError, DatabaseManager, database_connection, _maintenance_marker
from app.security.event_store import SecurityEventStore
from app.security.identity import AuthorizationError

LOG = logging.getLogger(__name__)
TERMINAL = "status IN ('resolved','false_positive')"
# Child-first order. A retained child pins its parent, including optional evidence.
RULES = {
    "alert_notifications": ("requested_at_utc", f"alert_id IN (SELECT alert_id FROM intrusion_alerts WHERE {TERMINAL})"),
    **{t: ("occurred_at_utc", f"alert_id IN (SELECT alert_id FROM intrusion_alerts WHERE {TERMINAL})")
       for t in ("alert_notes", "alert_assignments", "alert_status_history")},
    "intrusion_alerts": ("updated_at_utc", TERMINAL + "".join(
        f" AND NOT EXISTS (SELECT 1 FROM {t} c WHERE c.alert_id=intrusion_alerts.alert_id)"
        for t in ("alert_notes", "alert_assignments", "alert_status_history", "alert_notifications"))),
    "security_events": ("timestamp", """NOT EXISTS (SELECT 1 FROM intrusion_alerts WHERE event_id=security_events.id)
        """),
    "network_flows": ("last_seen_at_utc", """event_id IS NULL AND NOT EXISTS
        (SELECT 1 FROM security_events e WHERE e.network_flow_id=network_flows.flow_id OR e.flow_id=network_flows.flow_id)
        AND monitoring_session_id IN (SELECT monitoring_session_id FROM monitoring_sessions WHERE ended_at_utc IS NOT NULL)"""),
    "monitoring_sessions": ("ended_at_utc", """status IN ('stopped','failed') AND NOT EXISTS
        (SELECT 1 FROM network_flows f WHERE f.monitoring_session_id=monitoring_sessions.monitoring_session_id)
        AND NOT EXISTS (SELECT 1 FROM security_events e WHERE e.monitoring_session_id=monitoring_sessions.monitoring_session_id)"""),
    "device_activity": ("occurred_at_utc", "1"),
    "device_policy_decisions": ("decided_at_utc", "1"),
    "authentication_history": ("occurred_at_utc", "1"),
    "sessions": ("coalesce(revoked_at_utc,expires_at_utc)", "1"),
    "audit_records": ("occurred_at_utc", "1"),
    "db_audit": ("timestamp", "1"),
}
TARGETS = (*RULES, "backups")


def now():
    return datetime.now(timezone.utc)


def _log(db, actor, action, outcome="success", **details):
    stamp = now().isoformat()
    uid = actor.user_id if actor else None
    data = json.dumps(details, sort_keys=True)
    db.execute("INSERT INTO maintenance_history VALUES(NULL,?,?,?,?,?)", (stamp, uid, action, outcome, data))
    db.execute("""INSERT INTO audit_records VALUES(NULL,?,?,?,'maintenance',?,?,?)""",
               (stamp, uid, action, details.get("backup_id"), outcome, data))


def _settings(db):
    cur = db.execute("SELECT * FROM maintenance_settings WHERE id=1")
    row = dict(zip([col[0] for col in cur.description], cur.fetchone()))
    row["retention_days"] = json.loads(row["retention_days"])
    return row


def _require(identity, db, actor, permission, recent=False):
    if identity._session_row(db, actor, touch=False) is None or not db.execute("""
        SELECT 1 FROM user_roles JOIN role_permissions USING(role_id) JOIN permissions USING(permission_id)
        WHERE user_id=? AND permission_key=?""", (actor.user_id, permission)).fetchone():
        raise AuthorizationError("Session expired or permission denied.")
    if recent:
        identity._require_recent_reauthentication(db, actor)


class Administration:
    def __init__(self, identity):
        self.identity = identity
        self.path = identity.database_path
        self.manager = DatabaseManager(SecurityEventStore(self.path))

    @contextmanager
    def _operation(self, actor, permission, name):
        self.identity.require_permission(actor, permission)
        try:
            yield
        except Exception as exc:
            with database_connection(self.path) as db, db:
                _log(db, actor, name, "failure", error=type(exc).__name__)
            raise

    def backups(self, actor, search=""):
        with self._operation(actor, "database.backup.create", "list"):
            copies = self.manager.list_backups()
            return [b for b in copies if search.casefold() in
                    f"{b.backup_id} {b.purpose} {b.created_at_utc}".casefold()]

    def verify(self, actor, backup_id, *, readiness=False):
        permission = "database.maintenance" if readiness else "database.backup.create"
        action = "recovery_check" if readiness else "verify"
        with self._operation(actor, permission, action):
            if _maintenance_marker(self.path).exists():
                raise DatabaseError("Offline maintenance in progress.")
            item = next((b for b in self.manager.list_backups(verify=False) if b.backup_id == backup_id), None)
            if not item:
                raise ValueError("Select a managed backup.")
            info = self.manager.verify_backup(item.path)
            with database_connection(self.path) as db, db:
                _log(db, actor, action, backup_id=info.backup_id, version=info.schema_version)
            return info

    def settings(self, actor):
        self.identity.require_permission(actor, "database.maintenance")
        with database_connection(self.path) as db:
            return _settings(db)

    def schedule(self, actor, enabled, hours):
        with self._operation(actor, "database.backup.create", "schedule"):
            if type(enabled) is not bool or type(hours) is not int or not 1 <= hours <= 8760:
                raise ValueError("Choose an interval of 1 to 8760 hours.")
            with database_connection(self.path) as db, db:
                db.execute("BEGIN IMMEDIATE")
                _require(self.identity, db, actor, "database.maintenance", True)
                db.execute("UPDATE maintenance_settings SET backup_enabled=?, interval_hours=?, next_backup=?",
                           (enabled, hours, now().isoformat() if enabled else None))
                _log(db, actor, "schedule", enabled=enabled, hours=hours)

    def backup(self, actor):
        with self._operation(actor, "database.backup.create", "manual_backup"):
            return self._backup(actor)

    def _backup(self, actor=None):
        # Reserve the SQLite writer across the due check and snapshot. Backup uses a separate reader.
        from app.database.manager import _write_backup
        kind = "manual" if actor else "scheduled"
        with database_connection(self.path) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cfg = _settings(db)
            if actor:
                _require(self.identity, db, actor, "database.backup.create")
            elif not cfg["backup_enabled"] or cfg["next_backup"] > now().isoformat():
                return
            try:
                with database_connection(self.path) as source:
                    info = _write_backup(source, self.path, purpose=kind, protected=False)
            except Exception as exc:
                db.execute("UPDATE maintenance_settings SET last_failure=?", (type(exc).__name__,))
                if not actor:
                    db.execute("UPDATE maintenance_settings SET next_backup=?", ((now()+timedelta(minutes=15)).isoformat(),))
                _log(db, actor, kind, "failure", error=type(exc).__name__)
                db.commit()
                raise
            due = (now()+timedelta(hours=cfg["interval_hours"])).isoformat() if cfg["backup_enabled"] else None
            db.execute("UPDATE maintenance_settings SET last_success=?,next_backup=?,last_failure=NULL",
                       (now().isoformat(), due))
            _log(db, actor, kind, backup_id=info.backup_id, size=info.size_bytes)
            return info

    def configure(self, actor, days, *, automatic=False, password="", confirm=False):
        with self._operation(actor, "database.retention.apply", "policy"):
            if type(automatic) is not bool or not isinstance(days, dict) or any(
                    k not in TARGETS or type(v) is not int or not 1 <= v <= 36500 for k, v in days.items()):
                raise ValueError("Use whole days from 1 to 36500. Omit targets to keep indefinitely.")
            if automatic and (confirm is not True or not days or not self.identity.reauthenticate(actor, password)):
                raise AuthorizationError("Automatic cleanup requires confirmation and reauthentication.")
            with database_connection(self.path) as db, db:
                db.execute("BEGIN IMMEDIATE")
                _require(self.identity, db, actor, "database.retention.apply", True)
                db.execute("UPDATE maintenance_settings SET retention_days=?, auto_cleanup=?, next_cleanup=?",
                           (json.dumps(days), automatic, (now()+timedelta(days=1)).isoformat() if automatic else None))
                _log(db, actor, "policy", days=days, automatic=automatic)

    def preview(self, actor):
        with self._operation(actor, "database.retention.preview", "preview"):
            return self._cleanup(actor, preview=True)

    def apply(self, actor, preview, *, password, confirm=False):
        with self._operation(actor, "database.retention.apply", "cleanup"):
            if confirm is not True or not preview or not self.identity.reauthenticate(actor, password):
                raise AuthorizationError("Confirm the preview and verify your password.")
            return self._cleanup(actor, expected=preview)

    def _cleanup(self, actor=None, preview=False, expected=None):
        from app.database.manager import RetentionPreview
        with database_connection(self.path) as db, db:
            db.execute("BEGIN IMMEDIATE")
            cfg = _settings(db)
            if actor:
                _require(self.identity, db, actor, "database.retention.preview" if preview else "database.retention.apply", not preview)
            elif not cfg["auto_cleanup"] or cfg["next_cleanup"] > now().isoformat():
                return
            days = cfg["retention_days"]
            if not days:
                raise ValueError("Configure a retention policy first.")
            cutoff = datetime.fromisoformat(expected["as_of"]) if expected else now()
            if cutoff > now() or now()-cutoff > timedelta(minutes=10):
                raise ValueError("Refresh the retention preview.")
            files = ()
            if "backups" in days:
                backups = [b for b in self.manager.list_backups() if b.verified]
                files = tuple(b for b in backups[1:] if not b.protected and
                              datetime.fromisoformat(b.created_at_utc) < cutoff-timedelta(days=days["backups"]))
            counts = {}
            digest = hashlib.sha256()
            db.execute("SAVEPOINT candidates")
            for table, (column, predicate) in RULES.items():
                if table not in days:
                    continue
                stamp = (cutoff-timedelta(days=days[table])).isoformat()
                where = f"julianday({column}) < julianday(?) AND ({predicate})"
                for row in db.execute(f"SELECT rowid FROM {table} WHERE {where} ORDER BY rowid", (stamp,)):
                    digest.update(f"{table}/{row[0]},".encode())
                counts[table] = db.execute(f"DELETE FROM {table} WHERE {where}", (stamp,)).rowcount
            if preview:
                db.execute("ROLLBACK TO candidates")
            db.execute("RELEASE candidates")
            plan = dict(as_of=cutoff.isoformat(), days=days, counts=counts, fingerprint=digest.hexdigest(),
                        backups=[b.backup_id for b in files], backup_bytes=sum(b.size_bytes for b in files))
            if expected is not None and expected != plan:
                raise ValueError("Candidates changed. Refresh the preview.")
            if db.execute("PRAGMA foreign_key_check").fetchone():
                raise DatabaseError("Retention integrity check failed.")
            if not actor:
                db.execute("UPDATE maintenance_settings SET next_cleanup=?", ((now()+timedelta(days=1)).isoformat(),))
            _log(db, actor, "preview" if preview else "cleanup_rows", **plan)
            db.commit()
            if files and not preview:
                self.manager.apply_retention(RetentionPreview(files, (), ()), confirm=True)
                with db:
                    _log(db, actor, "cleanup_files", deleted=len(files))
            return plan

    def _tick(self):
        with database_connection(self.path) as db:
            cfg = _settings(db)
        if cfg["backup_enabled"] and cfg["next_backup"] <= now().isoformat():
            self._backup()
        if cfg["auto_cleanup"] and cfg["next_cleanup"] <= now().isoformat():
            try:
                self._cleanup()
            except Exception as exc:
                with database_connection(self.path) as db, db:
                    db.execute("UPDATE maintenance_settings SET auto_cleanup=0,next_cleanup=NULL")
                    _log(db, None, "automatic_cleanup", "failure", error=type(exc).__name__)
                raise


class Scheduler:
    def __init__(self, identity):
        self.service = Administration(identity)
        self.stop = threading.Event()
        self.worker = threading.Thread(target=self._run, name="local-maintenance", daemon=True)

    def _run(self):
        while not self.stop.is_set():
            try:
                self.service._tick()
            except Exception as exc:
                LOG.error("Maintenance failed (%s)", type(exc).__name__)
            self.stop.wait(60)

    def close(self):
        self.stop.set()
        self.worker.join()
