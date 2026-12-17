"""Authorized device inventory, application-recorded policies and network metadata."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone, timedelta
import hashlib
import ipaddress
import json
import logging
import math
import queue
import re
import threading
import uuid
from pathlib import Path

from app.database.manager import database_connection, initialize_database
from app.security.identity import AuthorizationError, IdentitySession, IdentityService

logger = logging.getLogger(__name__)
_IDENTIFIER_TYPES = {"windows_pnp", "interface_guid", "mac_address", "application_id"}
_DECISIONS = {"allow", "restrict", "block"}
_DECISION_ORDER = {"allow": 0, "restrict": 1, "block": 2}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _page(limit: int, offset: int) -> None:
    if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
        raise ValueError("Invalid page bounds")


def _audit(db, when: str, action: str, actor_id: int | None, object_type: str,
           object_id: str | int | None, outcome: str = "success", details: dict | None = None) -> None:
    payload = {"actor_user_id": actor_id, "object_type": object_type,
               "object_id": object_id, "outcome": outcome}
    if details:
        payload.update(details)
    db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
               (when, action, 1 if outcome == "success" else 0,
                json.dumps(payload, sort_keys=True, separators=(",", ":"))))


@dataclass(frozen=True)
class DevicePolicyDecision:
    device_id: int
    decision: str
    reason_code: str
    policy_id: int | None
    enforcement_status: str = "application_recorded"


class DeviceManagementService:
    """SQLite inventory/policy service. Hardware identifiers are hashed on receipt."""

    def __init__(self, database_path: str | Path, identity: IdentityService) -> None:
        self.database_path = Path(database_path).resolve()
        if identity is not None and self.database_path != identity.database_path:
            raise AuthorizationError("Database mismatch.")
        self.identity = identity

    def _ready(self) -> None:
        initialize_database(self.database_path)

    def register_device(self, actor: IdentitySession, identifiers: dict[str, str], *,
                        classification: str = "unknown", display_name: str | None = None,
                        connected: bool = True) -> int:
        self.identity.require_permission(actor, "devices.register")
        if not isinstance(identifiers, dict) or not identifiers or len(identifiers) > 8:
            raise ValueError("One to eight device identifiers are required")
        if any(kind not in _IDENTIFIER_TYPES or not isinstance(value, str) or not value.strip() or len(value) > 512
               for kind, value in identifiers.items()):
            raise ValueError("Invalid device identifier")
        if classification not in {"unknown", "network_adapter", "removable_storage", "workstation", "mobile", "other"}:
            raise ValueError("Invalid device classification")
        if display_name is not None and (not isinstance(display_name, str) or len(display_name.strip()) > 120):
            raise ValueError("Invalid device display name")
        # Domain-separated hashes avoid storing raw PNP IDs, MACs, or serial-like values.
        hashes = {kind: hashlib.sha256(("securework-device-v1\0" + kind + "\0" + value.strip().casefold()).encode()).hexdigest()
                  for kind, value in identifiers.items()}
        self._ready()
        when = _now()
        with database_connection(self.database_path) as db, db:
            matches = set()
            for kind, digest in hashes.items():
                row = db.execute("SELECT device_id FROM device_identifiers WHERE identifier_type=? AND identifier_hash=?",
                                 (kind, digest)).fetchone()
                if row:
                    matches.add(int(row[0]))
            if len(matches) > 1:
                raise ValueError("Provided identifiers resolve to conflicting registered devices")
            device_id = next(iter(matches), None)
            if device_id is None:
                status = "connected" if connected else "disconnected"
                cursor = db.execute("""INSERT INTO devices(classification,display_name,connection_status,
                    first_seen_at_utc,last_seen_at_utc,created_at_utc,updated_at_utc,created_by)
                    VALUES (?,?,?,?,?,?,?,?)""",
                    (classification, display_name.strip() if display_name else None, status, when, when, when, when, actor.user_id))
                device_id = int(cursor.lastrowid)
                db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id,details_json) VALUES (?,?,?,?,?)",
                           (device_id, "registered", when, actor.user_id,
                            json.dumps({"classification": classification}, sort_keys=True)))
                _audit(db, when, "device_registration", actor.user_id, "device", device_id,
                       details={"classification": classification})
            else:
                previous = db.execute("SELECT connection_status FROM devices WHERE device_id=?", (device_id,)).fetchone()[0]
                db.execute("UPDATE devices SET last_seen_at_utc=?,updated_at_utc=?,connection_status=?,"
                           "display_name=COALESCE(?,display_name),classification=? WHERE device_id=?",
                           (when, when, "connected" if connected else "disconnected",
                            display_name.strip() if display_name else None, classification, device_id))
                new_state = "connected" if connected else "disconnected"
                if previous != new_state:
                    db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id,details_json) VALUES (?,?,?,?,?)",
                               (device_id, new_state, when, actor.user_id,
                                json.dumps({"source": "device_observation"}, sort_keys=True)))
            for kind, digest in hashes.items():
                prior = db.execute("SELECT device_id FROM device_identifiers WHERE identifier_type=? AND identifier_hash=?",
                                   (kind, digest)).fetchone()
                if prior is None:
                    db.execute("INSERT INTO device_identifiers(device_id,identifier_type,identifier_hash,first_seen_at_utc,last_seen_at_utc) VALUES (?,?,?,?,?)",
                               (device_id, kind, digest, when, when))
                elif int(prior[0]) == device_id:
                    db.execute("UPDATE device_identifiers SET last_seen_at_utc=? WHERE identifier_type=? AND identifier_hash=?",
                               (when, kind, digest))
            self._record_policy_decision(db, actor.user_id, device_id, when)
            return device_id

    def _record_policy_decision(self, db, actor_id: int | None, device_id: int, when: str) -> DevicePolicyDecision:
        device = db.execute("SELECT classification,trust_status,restriction_status FROM devices WHERE device_id=?",
                            (device_id,)).fetchone()
        policies = db.execute("""SELECT policy_id,target_type,target_value,decision,priority FROM device_policies
            WHERE active=1 AND ((target_type='device' AND target_value=?) OR
                (target_type='classification' AND target_value=?))""",
            (str(device_id), device[0])).fetchall()
        if not policies and device[0] == "unknown":
            policies = db.execute("SELECT policy_id,target_type,target_value,decision,priority FROM device_policies WHERE active=1 AND target_type='default' AND target_value='*'").fetchall()
        if policies:
            # Priority decides first. Ties use the restrictive order; stable ID resolves exact ties.
            chosen = sorted(policies, key=lambda p: (-p[4], -_DECISION_ORDER[p[3]], p[0]))[0]
            action, policy_id = chosen[3], int(chosen[0])
            reason = "policy_match"
        else:
            action = "restrict" if device[1] != "trusted" or device[2] != "unrestricted" else "allow"
            policy_id = None
            reason = "default_untrusted" if action == "restrict" else "trusted_device"
        db.execute("UPDATE devices SET restriction_status=?,updated_at_utc=? WHERE device_id=?",
                   ({"allow": "unrestricted", "restrict": "restricted", "block": "blocked"}[action], when, device_id))
        db.execute("INSERT INTO device_policy_decisions(device_id,policy_id,result,reason_code,enforcement_status,decided_at_utc,actor_user_id) VALUES (?,?,?,?,?,?,?)",
                   (device_id, policy_id, action, reason, "application_recorded", when, actor_id))
        db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id,details_json) VALUES (?,?,?,?,?)",
                   (device_id, "policy_decision", when, actor_id,
                    json.dumps({"decision": action, "enforcement": "application_recorded", "reason": reason}, sort_keys=True)))
        _audit(db, when, "device_policy_decision", actor_id, "device", device_id,
               details={"decision": action, "policy_id": policy_id, "enforcement": "application_recorded"})
        return DevicePolicyDecision(device_id, action, reason, policy_id)

    def authorize_capture(self, actor, pnp_identifier):
        """Desktop capture requires a current trusted adapter in addition to USB approval."""
        self.identity.require_permission(actor,"network.capture.manage")
        current = self.lookup_device(actor, {"windows_pnp":pnp_identifier})
        if not current or current["classification"] != "network_adapter" or current["connection_status"] != "connected":
            raise PermissionError("Refresh the USB adapter in System to register the connected device.")
        if current["restriction_status"] == "blocked":
            raise PermissionError("Device is blocked. Review it in Database > Devices.")
        if current["trust_status"] != "trusted" or current["restriction_status"] != "unrestricted":
            raise PermissionError("An administrator must choose Trust adapter on the Network page before monitoring.")
        if self.evaluate_device(actor,current["device_id"]).decision != "allow":
            raise PermissionError("Capture restricted by current device policy.")
        return current["device_id"]

    def evaluate_device(self, actor: IdentitySession, device_id: int) -> DevicePolicyDecision:
        self.identity.require_permission(actor, "devices.view")
        self._ready()
        when = _now()
        with database_connection(self.database_path) as db, db:
            if db.execute("SELECT 1 FROM devices WHERE device_id=?", (device_id,)).fetchone() is None:
                raise ValueError("Device not found")
            result = self._record_policy_decision(db, actor.user_id, device_id, when)
            return result

    def set_device_status(self, actor: IdentitySession, device_id: int, *, trust_status: str | None = None,
                          restriction_status: str | None = None) -> None:
        self.identity.require_permission(actor, "devices.status.manage")
        if trust_status is not None and trust_status not in {"untrusted", "trusted"}:
            raise ValueError("Invalid trust status")
        if restriction_status is not None and restriction_status not in {"unrestricted", "restricted", "blocked"}:
            raise ValueError("Invalid restriction status")
        if trust_status is None and restriction_status is None:
            raise ValueError("At least one status change is required")
        self._ready()
        when = _now()
        with database_connection(self.database_path) as db, db:
            self._write_device_status(db, actor, device_id, trust_status, restriction_status, when)

    def trust_connected_adapter(self, actor: IdentitySession, device_id: int, pnp_identifier: str) -> None:
        """Apply an administrator's explicit choice for one registered USB adapter."""
        self.identity.require_permission(actor, "devices.status.manage")
        self.identity.require_permission(actor, "network.capture.manage")
        if not pnp_identifier or not pnp_identifier.strip().upper().startswith("USB\\"):
            raise ValueError("A USB device identifier is required.")
        digest = hashlib.sha256(
            ("securework-device-v1\0windows_pnp\0" + pnp_identifier.strip().casefold()).encode()
        ).hexdigest()
        self._ready()
        with database_connection(self.database_path) as db, db:
            db.execute("BEGIN IMMEDIATE")
            self.identity._require_current_admin(db, actor)
            rows = db.execute("""SELECT i.identifier_hash, d.restriction_status
                FROM devices d JOIN device_identifiers i ON d.device_id=i.device_id
                WHERE d.device_id=? AND d.classification='network_adapter'
                AND d.connection_status='connected' AND i.identifier_type='windows_pnp'""",
                (device_id,)).fetchall()
            if len(rows) != 1 or rows[0][0] != digest:
                raise PermissionError("The connected device changed. Refresh the USB adapter in System.")
            if rows[0][1] == "blocked":
                raise PermissionError("Device is blocked. Review it in Database > Devices.")
            when = _now()
            self._write_device_status(db, actor, device_id, "trusted", "unrestricted", when)
            if self._record_policy_decision(db, actor.user_id, device_id, when).decision != "allow":
                raise PermissionError("Device policy prevents trust. Review Database > Policies.")

    @staticmethod
    def _write_device_status(db, actor, device_id, trust_status, restriction_status, when):
        old = db.execute("SELECT trust_status,restriction_status FROM devices WHERE device_id=?", (device_id,)).fetchone()
        if old is None:
            raise ValueError("Device not found")
        trust = trust_status or old[0]
        restriction = restriction_status or old[1]
        db.execute("UPDATE devices SET trust_status=?,restriction_status=?,updated_at_utc=? WHERE device_id=?",
                   (trust, restriction, when, device_id))
        if trust_status is not None:
            db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id,details_json) VALUES (?,?,?,?,?)",
                       (device_id, "trust_changed", when, actor.user_id, json.dumps({"from": old[0], "to": trust})))
        if restriction_status is not None:
            db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id,details_json) VALUES (?,?,?,?,?)",
                       (device_id, "restriction_changed", when, actor.user_id,
                        json.dumps({"from": old[1], "to": restriction, "enforcement": "application_recorded"})))
        _audit(db, when, "device_status_change", actor.user_id, "device", device_id,
               details={"trust_status": trust, "restriction_status": restriction})

    def set_connection(self, actor: IdentitySession, device_id: int, connected: bool) -> None:
        self.identity.require_permission(actor, "devices.register")
        if type(connected) is not bool:
            raise ValueError("connected must be boolean")
        self._ready()
        when = _now()
        status = "connected" if connected else "disconnected"
        with database_connection(self.database_path) as db, db:
            cursor = db.execute("UPDATE devices SET connection_status=?,last_seen_at_utc=?,updated_at_utc=? WHERE device_id=?",
                                (status, when, when, device_id))
            if not cursor.rowcount:
                raise ValueError("Device not found")
            db.execute("INSERT INTO device_activity(device_id,activity_type,occurred_at_utc,actor_user_id) VALUES (?,?,?,?)",
                       (device_id, status, when, actor.user_id))
            _audit(db, when, "device_" + status, actor.user_id, "device", device_id)

    def list_devices(self, actor: IdentitySession, *, search: str = "", limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "devices.view")
        _page(limit, offset)
        if not isinstance(search, str) or len(search) > 120:
            raise ValueError("Invalid search")
        self._ready()
        with database_connection(self.database_path) as db:
            rows = db.execute("""SELECT device_id,classification,display_name,trust_status,restriction_status,
                connection_status,first_seen_at_utc,last_seen_at_utc FROM devices
                WHERE (?='' OR instr(lower(coalesce(display_name,'')||' '||classification),lower(?))>0)
                ORDER BY last_seen_at_utc DESC,device_id LIMIT ? OFFSET ?""",
                (search, search, limit, offset)).fetchall()
            cols = [c[0] for c in db.execute("SELECT device_id,classification,display_name,trust_status,restriction_status,connection_status,first_seen_at_utc,last_seen_at_utc FROM devices LIMIT 0").description]
            return [dict(zip(cols, row)) for row in rows]

    def lookup_device(self, actor: IdentitySession, identifiers: dict[str, str]) -> dict | None:
        self.identity.require_permission(actor, "devices.view")
        if not isinstance(identifiers, dict) or not identifiers:
            raise ValueError("At least one identifier is required")
        hashes = []
        for kind, value in identifiers.items():
            if kind not in _IDENTIFIER_TYPES or not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise ValueError("Invalid device identifier")
            digest = hashlib.sha256(("securework-device-v1\0" + kind + "\0" + value.strip().casefold()).encode()).hexdigest()
            hashes.append((kind, digest))
        self._ready()
        with database_connection(self.database_path) as db:
            matches = set()
            for kind, digest in hashes:
                row = db.execute("SELECT device_id FROM device_identifiers WHERE identifier_type=? AND identifier_hash=?",
                                 (kind, digest)).fetchone()
                if row:
                    matches.add(int(row[0]))
            if len(matches) > 1:
                raise ValueError("Identifiers resolve to conflicting registered devices")
            if not matches:
                return None
            row = db.execute("SELECT device_id,classification,display_name,trust_status,restriction_status,connection_status,first_seen_at_utc,last_seen_at_utc FROM devices WHERE device_id=?",
                             (next(iter(matches)),)).fetchone()
            keys = ("device_id", "classification", "display_name", "trust_status", "restriction_status", "connection_status", "first_seen_at_utc", "last_seen_at_utc")
            return dict(zip(keys, row))

    def device_history(self, actor: IdentitySession, device_id: int, *, search: str = "",
                       limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "devices.view")
        _page(limit, offset)
        if not isinstance(search, str) or len(search) > 200:
            raise ValueError("Invalid history search")
        self._ready()
        with database_connection(self.database_path) as db:
            rows = db.execute("""SELECT activity_id,activity_type,occurred_at_utc,actor_user_id,details_json
                FROM device_activity WHERE device_id=? AND (?='' OR instr(lower(activity_type||' '||details_json),lower(?))>0)
                ORDER BY occurred_at_utc DESC,activity_id DESC LIMIT ? OFFSET ?""",
                              (device_id, search, search, limit, offset)).fetchall()
            return [dict(zip(("activity_id", "activity_type", "occurred_at_utc", "actor_user_id", "details_json"), row)) for row in rows]

    def summary(self, actor: IdentitySession) -> dict[str, int]:
        self.identity.require_permission(actor, "devices.view")
        self._ready()
        with database_connection(self.database_path) as db:
            row = db.execute("""SELECT count(*),sum(connection_status='connected'),sum(trust_status='trusted'),
                sum(restriction_status IN ('restricted','blocked')) FROM devices""").fetchone()
            return {"total": int(row[0] or 0), "connected": int(row[1] or 0),
                    "trusted": int(row[2] or 0), "restricted": int(row[3] or 0)}

    def recent_activity(self, actor: IdentitySession, *, limit: int = 5) -> list[dict]:
        self.identity.require_permission(actor, "devices.view")
        if type(limit) is not int or not 1 <= limit <= 50:
            raise ValueError("Invalid activity limit")
        self._ready()
        with database_connection(self.database_path) as db:
            rows = db.execute("""SELECT a.activity_type,a.occurred_at_utc,d.display_name,d.classification,
                a.details_json FROM device_activity a LEFT JOIN devices d ON d.device_id=a.device_id
                ORDER BY a.occurred_at_utc DESC,a.activity_id DESC LIMIT ?""", (limit,)).fetchall()
            keys = ("activity_type", "occurred_at_utc", "display_name", "classification", "details_json")
            return [dict(zip(keys, row)) for row in rows]

    def create_policy(self, actor: IdentitySession, policy_key: str, target_type: str, target_value: str,
                      decision: str, *, priority: int = 100, active: bool = True) -> int:
        self.identity.require_permission(actor, "device_policies.manage")
        if not isinstance(policy_key, str) or not re.fullmatch(r"[A-Za-z0-9_.-]{1,100}", policy_key):
            raise ValueError("Invalid policy key")
        if target_type not in {"default", "device", "classification"} or not isinstance(target_value, str) or not target_value.strip() or len(target_value) > 200:
            raise ValueError("Invalid policy target")
        target_value = target_value.strip()
        if target_type == "default" and target_value != "*":
            raise ValueError("Default policy target must be '*'")
        if target_type == "device" and (not target_value.isdecimal() or int(target_value) < 1):
            raise ValueError("Device policy target must be a positive device ID")
        if target_type == "classification" and target_value not in {"unknown", "network_adapter", "removable_storage", "workstation", "mobile", "other"}:
            raise ValueError("Invalid device classification policy target")
        if decision not in _DECISIONS or type(priority) is not int or not 0 <= priority <= 1_000_000 or type(active) is not bool:
            raise ValueError("Invalid policy decision, priority, or active flag")
        self._ready()
        when = _now()
        with database_connection(self.database_path) as db, db:
            row = db.execute("SELECT policy_id FROM device_policies WHERE policy_key=?", (policy_key,)).fetchone()
            if row:
                policy_id = int(row[0])
                db.execute("UPDATE device_policies SET target_type=?,target_value=?,decision=?,priority=?,active=?,updated_at_utc=?,updated_by=? WHERE policy_id=?",
                           (target_type, target_value.strip(), decision, priority, int(active), when, actor.user_id, policy_id))
                action = "device_policy_update"
            else:
                cursor = db.execute("INSERT INTO device_policies(policy_key,target_type,target_value,decision,priority,active,created_at_utc,updated_at_utc,created_by,updated_by) VALUES (?,?,?,?,?,?,?,?,?,?)",
                                    (policy_key, target_type, target_value.strip(), decision, priority, int(active), when, when, actor.user_id, actor.user_id))
                policy_id = int(cursor.lastrowid)
                action = "device_policy_create"
            _audit(db, when, action, actor.user_id, "device_policy", policy_id,
                   details={"policy_key": policy_key, "target_type": target_type,
                            "target_value": target_value.strip(), "decision": decision,
                            "priority": priority, "active": active})
            return policy_id

    def list_policies(self, actor: IdentitySession, *, active_only: bool = False,
                      limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "device_policies.manage")
        _page(limit, offset)
        if type(active_only) is not bool:
            raise ValueError("active_only must be boolean")
        self._ready()
        with database_connection(self.database_path) as db:
            rows = db.execute("SELECT policy_id,policy_key,target_type,target_value,decision,priority,active,created_at_utc,updated_at_utc FROM device_policies WHERE (?=0 OR active=1) ORDER BY priority DESC,policy_id LIMIT ? OFFSET ?",
                              (int(active_only), limit, offset)).fetchall()
            keys = ("policy_id", "policy_key", "target_type", "target_value", "decision", "priority", "active", "created_at_utc", "updated_at_utc")
            return [dict(zip(keys, row)) for row in rows]

    def list_policy_decisions(self, actor: IdentitySession, *, device_id: int | None = None,
                              limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "devices.view")
        _page(limit, offset)
        self._ready()
        with database_connection(self.database_path) as db:
            rows = db.execute("SELECT decision_id,device_id,policy_id,result,reason_code,enforcement_status,decided_at_utc FROM device_policy_decisions WHERE (? IS NULL OR device_id=?) ORDER BY decided_at_utc DESC,decision_id DESC LIMIT ? OFFSET ?",
                              (device_id, device_id, limit, offset)).fetchall()
            keys = ("decision_id", "device_id", "policy_id", "result", "reason_code", "enforcement_status", "decided_at_utc")
            return [dict(zip(keys, row)) for row in rows]

    def retention_preview(self, actor: IdentitySession, *, activity_days: int = 90,
                          flow_days: int = 30, session_days: int = 90,
                          decision_days: int = 180) -> dict[str, int]:
        self.identity.require_permission(actor, "database.retention.preview")
        limits = {"device_activity": activity_days, "network_flows": flow_days,
                  "monitoring_sessions": session_days, "device_policy_decisions": decision_days}
        if any(type(days) is not int or not 1 <= days <= 3650 for days in limits.values()):
            raise ValueError("Retention age must be between 1 and 3650 days")
        self._ready()
        now = datetime.now(timezone.utc)
        result = {}
        with database_connection(self.database_path) as db:
            for table, days in limits.items():
                column = "decided_at_utc" if table == "device_policy_decisions" else "occurred_at_utc" if table == "device_activity" else "first_seen_at_utc" if table == "network_flows" else "started_at_utc"
                cutoff = (now - timedelta(days=days)).isoformat(timespec="seconds")
                result[table] = int(db.execute(f"SELECT count(*) FROM {table} WHERE {column}<?", (cutoff,)).fetchone()[0])
        return result


class NetworkMetadataStore:
    """Monitoring session APIs and a bounded batched writer for completed flow metadata."""

    def __init__(self, database_path: str | Path, identity: IdentityService, *,
                 queue_limit: int = 5000, batch_size: int = 100, flush_interval: float = 0.25) -> None:
        if type(queue_limit) is not int or queue_limit < 1 or type(batch_size) is not int or batch_size < 1:
            raise ValueError("Queue and batch sizes must be positive integers")
        if not math.isfinite(flush_interval) or flush_interval <= 0:
            raise ValueError("flush_interval must be positive")
        self.database_path = Path(database_path).resolve()
        if identity is not None and self.database_path != identity.database_path:
            raise AuthorizationError("Database mismatch.")
        self.identity = identity
        self._queue: queue.Queue = queue.Queue(maxsize=queue_limit)
        self.batch_size = batch_size
        self.flush_interval = flush_interval
        self._stop = threading.Event()
        self._lock = threading.Lock()
        self._thread: threading.Thread | None = None
        self._session_id: str | None = None
        self._dropped = 0
        self._written = 0
        self._last_error: str | None = None

    @property
    def dropped_flow_count(self) -> int:
        with self._lock:
            return self._dropped

    @property
    def last_error(self) -> str | None:
        with self._lock:
            return self._last_error

    def start_session(self, actor: IdentitySession, interface_label: str, identifier: str | None = None,
                      device_id: int | None = None) -> str:
        self.identity.require_permission(actor, "network.capture.manage")
        if not isinstance(interface_label, str) or not interface_label.strip() or len(interface_label) > 200:
            raise ValueError("Invalid network interface label")
        if self._session_id is not None or (self._thread is not None and self._thread.is_alive()):
            raise RuntimeError("A metadata session is already active")
        initialize_database(self.database_path)
        session_id = uuid.uuid4().hex
        when = _now()
        digest = hashlib.sha256(("securework-interface-v1\0" + identifier).encode("utf-8", "replace")).hexdigest() if identifier else None
        with database_connection(self.database_path) as db, db:
            db.execute("INSERT INTO monitoring_sessions(monitoring_session_id,device_id,interface_hash,interface_label,started_at_utc,status,started_by) VALUES (?,?,?,?,?,?,?)",
                       (session_id, device_id, digest, interface_label[:200], when, "running", actor.user_id))
            _audit(db, when, "monitoring_session_start", actor.user_id, "monitoring_session", session_id)
        self._session_id = session_id
        with self._lock:
            self._dropped = 0
            self._written = 0
            self._last_error = None
        self._stop.clear()
        self._thread = threading.Thread(target=self._writer, name="securework-flow-db-writer", daemon=True)
        self._thread.start()
        return session_id

    def enqueue_flow(self, flow) -> bool:
        session_id = self._session_id
        if session_id is None:
            return False
        try:
            record = self._validate_flow(session_id, flow)
            self._queue.put_nowait(record)
            return True
        except (ValueError, queue.Full) as exc:
            with self._lock:
                self._dropped += 1
                if self._last_error is None:
                    self._last_error = "invalid_flow_metadata" if isinstance(exc, ValueError) else "flow_queue_full"
            return False

    @staticmethod
    def _validate_flow(session_id: str, flow) -> tuple:
        if not isinstance(getattr(flow, "flow_id", None), str) or not 1 <= len(flow.flow_id) <= 64:
            raise ValueError("invalid flow id")
        try:
            source = str(ipaddress.ip_address(flow.source_ip))
            destination = str(ipaddress.ip_address(flow.destination_ip))
            first = float(flow.first_seen)
            last = float(flow.last_seen)
            duration = float(flow.duration)
            packets = flow.packet_count
            size = flow.total_bytes
            if not all(math.isfinite(value) for value in (first, last, duration)) or last < first or duration < 0:
                raise ValueError("invalid timestamps")
            if type(packets) is not int or type(size) is not int or packets <= 0 or size < 0:
                raise ValueError("invalid counts")
            ports = (flow.source_port, flow.destination_port)
            if any(port is not None and (type(port) is not int or not 0 <= port <= 65535) for port in ports):
                raise ValueError("invalid port")
            protocol = str(flow.protocol).upper()
            if not 1 <= len(protocol) <= 32 or not re.fullmatch(r"[A-Z0-9_-]+", protocol):
                raise ValueError("invalid protocol")
            first_utc = datetime.fromtimestamp(first, timezone.utc).isoformat(timespec="microseconds")
            last_utc = datetime.fromtimestamp(last, timezone.utc).isoformat(timespec="microseconds")
        except (AttributeError, TypeError, OverflowError, OSError) as exc:
            raise ValueError("invalid flow metadata") from exc
        return (flow.flow_id, session_id, source, destination, flow.source_port, flow.destination_port,
                protocol, packets, size, first_utc, last_utc, duration)

    def _writer(self) -> None:
        while not self._stop.is_set() or not self._queue.empty():
            try:
                first = self._queue.get(timeout=self.flush_interval)
            except queue.Empty:
                continue
            batch = [first]
            while len(batch) < self.batch_size:
                try:
                    batch.append(self._queue.get_nowait())
                except queue.Empty:
                    break
            try:
                initialize_database(self.database_path)
                now = _now()
                with database_connection(self.database_path) as db, db:
                    cursor = db.executemany("""INSERT INTO network_flows(flow_id,monitoring_session_id,source_ip,destination_ip,
                        source_port,destination_port,protocol,packet_count,byte_count,first_seen_at_utc,last_seen_at_utc,duration_seconds)
                        VALUES (?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(flow_id) DO NOTHING""", batch)
                    inserted = max(0, cursor.rowcount)
                    db.execute("UPDATE monitoring_sessions SET flow_count=flow_count+? WHERE monitoring_session_id=?",
                               (inserted, batch[0][1]))
                with self._lock:
                    self._written += inserted
            except Exception as exc:
                logger.exception("Network flow metadata batch write failed")
                with self._lock:
                    self._dropped += len(batch)
                    self._last_error = type(exc).__name__
            finally:
                for _ in batch:
                    self._queue.task_done()

    def stop_session(self, actor: IdentitySession | None, *, reason: str = "stopped", failed: bool = False,
                     packet_count: int = 0, flow_count: int = 0, error_code: str | None = None) -> None:
        session_id = self._session_id
        if session_id is None:
            return
        authorization_error = None
        if actor is not None:
            try:
                self.identity.require_permission(actor, "network.capture.manage")
            except AuthorizationError as exc:
                # Stopping capture and draining metadata is a fail-safe teardown.
                # The denial is audited by IdentityService; do not strand a writer.
                authorization_error = exc
        if not isinstance(reason, str) or len(reason) > 100 or type(packet_count) is not int or packet_count < 0:
            raise ValueError("Invalid monitoring stop metadata")
        self._stop.set()
        if self._thread:
            self._thread.join(timeout=max(30.0, self.flush_interval * 4))
            if self._thread.is_alive():
                with self._lock:
                    self._last_error = "writer_shutdown_timeout"
        when = _now()
        status = "failed" if failed or self.last_error or self.dropped_flow_count else "stopped"
        try:
            initialize_database(self.database_path)
            with database_connection(self.database_path) as db, db:
                with self._lock:
                    dropped = self._dropped
                db.execute("UPDATE monitoring_sessions SET ended_at_utc=?,status=?,stop_reason=?,packet_count=?,flow_count=MAX(flow_count,?),dropped_flow_count=?,error_code=? WHERE monitoring_session_id=?",
                           (when, status, reason[:100], packet_count, flow_count, dropped,
                            (error_code or self.last_error)[:100] if (error_code or self.last_error) else None, session_id))
                db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                           (when, "monitoring_session_failed" if status == "failed" else "monitoring_session_stop", 1,
                            json.dumps({"monitoring_session_id": session_id, "reason": reason[:100], "dropped_flows": dropped,
                                        "actor_user_id": actor.user_id if actor else None}, sort_keys=True)))
        finally:
            self._session_id = None
            if self._thread is None or not self._thread.is_alive():
                self._thread = None
        if authorization_error is not None:
            raise authorization_error

    def recent_flows(self, actor: IdentitySession, *, limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "network_metadata.view")
        _page(limit, offset)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as db:
            rows = db.execute("SELECT flow_id,monitoring_session_id,source_ip,destination_ip,source_port,destination_port,protocol,packet_count,byte_count,first_seen_at_utc,last_seen_at_utc,duration_seconds,event_id FROM network_flows ORDER BY first_seen_at_utc DESC LIMIT ? OFFSET ?",
                              (limit, offset)).fetchall()
            keys = ("flow_id", "monitoring_session_id", "source_ip", "destination_ip", "source_port", "destination_port", "protocol", "packet_count", "byte_count", "first_seen_at_utc", "last_seen_at_utc", "duration_seconds", "event_id")
            return [dict(zip(keys, row)) for row in rows]

    def recent_sessions(self, actor: IdentitySession, *, limit: int = 100, offset: int = 0) -> list[dict]:
        self.identity.require_permission(actor, "network_metadata.view")
        _page(limit, offset)
        initialize_database(self.database_path)
        with database_connection(self.database_path) as db:
            rows = db.execute("SELECT monitoring_session_id,interface_label,started_at_utc,ended_at_utc,status,stop_reason,packet_count,flow_count,dropped_flow_count,error_code FROM monitoring_sessions ORDER BY started_at_utc DESC LIMIT ? OFFSET ?",
                              (limit, offset)).fetchall()
            keys = ("monitoring_session_id", "interface_label", "started_at_utc", "ended_at_utc", "status", "stop_reason", "packet_count", "flow_count", "dropped_flow_count", "error_code")
            return [dict(zip(keys, row)) for row in rows]
