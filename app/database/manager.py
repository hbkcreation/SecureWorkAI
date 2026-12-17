"""SQLite lifecycle, migrations, local backups and offline recovery.

The desktop database uses SQLite's rollback journal (DELETE mode). Connections
are short lived, foreign keys and a busy timeout are configured centrally, and
all in-process operations on one file share a re-entrant lock.
"""
from __future__ import annotations

from contextlib import closing, contextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
import hashlib
import json
import logging
import os
from pathlib import Path
import shutil
import sqlite3
import stat
import tempfile
import threading
import uuid
from app.security.test_isolation import assert_safe_in_tests


BUSY_TIMEOUT_SECONDS = 5.0
CURRENT_SCHEMA_VERSION = 5
_BACKUP_DIRNAME = "db_backups"
_BACKUP_PREFIX = "events-"
_BACKUP_PURPOSES = {"manual", "scheduled", "pre-migration", "pre-restore"}
_locks_guard = threading.Lock()
_database_locks: dict[str, threading.RLock] = {}
logger = logging.getLogger(__name__)


class DatabaseError(RuntimeError):
    """Base class for safe, user-facing database failures."""


class DatabasePathError(DatabaseError):
    """A database or backup path is not a supported regular local file."""


class MigrationError(DatabaseError):
    """A database cannot be migrated safely."""


class BackupError(DatabaseError):
    """A local database backup could not be created or verified."""


class RestoreError(DatabaseError):
    """An offline restore could not be completed safely."""


@dataclass(frozen=True)
class BackupInfo:
    backup_id: str
    path: Path
    created_at_utc: str
    size_bytes: int
    sha256: str
    schema_version: int
    integrity: str
    purpose: str
    protected: bool
    verified: bool


@dataclass(frozen=True)
class RetentionPreview:
    eligible: tuple[BackupInfo, ...]
    retained: tuple[BackupInfo, ...]
    reasons: tuple[str, ...]
    minimum_verified: int = 1


def _lock_for(path: Path) -> threading.RLock:
    key = os.path.normcase(str(path.resolve(strict=False)))
    with _locks_guard:
        return _database_locks.setdefault(key, threading.RLock())


def _is_reparse_point(path: Path) -> bool:
    try:
        metadata = path.lstat()
    except FileNotFoundError:
        return path.is_symlink()
    attrs = getattr(metadata, "st_file_attributes", 0)
    return path.is_symlink() or bool(attrs & getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400))


def _reject_reparse_components(path: Path) -> None:
    absolute = Path(os.path.abspath(path))
    for component in (absolute, *absolute.parents):
        if (component.exists() or component.is_symlink()) and _is_reparse_point(component):
            raise DatabasePathError("Database and backup paths cannot pass through symbolic links or reparse points.")


def _validate_db_path(path: str | Path, *, allow_missing: bool = True) -> Path:
    if not isinstance(path, (str, Path)) or not str(path).strip():
        raise DatabasePathError("Database path must name a local file.")
    _reject_reparse_components(Path(path).expanduser())
    raw_candidate = assert_safe_in_tests(path, purpose="database manager database")
    _reject_reparse_components(raw_candidate)
    candidate = raw_candidate.resolve(strict=False)
    if candidate.exists():
        if _is_reparse_point(candidate) or candidate.is_dir() or not candidate.is_file():
            raise DatabasePathError("Database path must be a regular file, not a link or directory.")
        if candidate.stat().st_size and not _has_sqlite_header(candidate):
            raise DatabasePathError("Database file is not a valid SQLite database.")
    elif not allow_missing:
        raise DatabasePathError("Database file does not exist.")
    return candidate


def _has_sqlite_header(path: Path) -> bool:
    try:
        with path.open("rb") as stream:
            return stream.read(16) == b"SQLite format 3\x00"
    except OSError as exc:
        raise DatabasePathError("Database file cannot be read.") from exc


def _maintenance_marker(path: Path) -> Path:
    return path.with_name(f".{path.name}.maintenance")


def connect(path: str | Path, *, maintenance: bool = False,
            readonly: bool = False) -> sqlite3.Connection:
    """Open one configured connection; callers must close it deterministically."""
    resolved = _validate_db_path(path)
    if readonly and not resolved.is_file():
        raise DatabasePathError("Read-only database path does not exist.")
    if not maintenance and _maintenance_marker(resolved).exists():
        raise DatabaseError("Database is in offline maintenance; retry after maintenance completes.")
    if readonly:
        db = sqlite3.connect(resolved.as_uri() + "?mode=ro", uri=True,
                             timeout=BUSY_TIMEOUT_SECONDS)
    else:
        db = sqlite3.connect(resolved, timeout=BUSY_TIMEOUT_SECONDS)
    try:
        db.execute("PRAGMA foreign_keys=ON")
        db.execute(f"PRAGMA busy_timeout={int(BUSY_TIMEOUT_SECONDS * 1000)}")
        db.execute("PRAGMA trusted_schema=OFF")
        if not readonly:
            db.execute("PRAGMA synchronous=FULL")
    except sqlite3.Error:
        db.close()
        raise
    return db


@contextmanager
def database_connection(path: str | Path):
    """Serialize an in-process operation and close its SQLite handle on exit."""
    resolved = _validate_db_path(path)
    with _lock_for(resolved):
        with closing(connect(resolved)) as db:
            yield db


def _backup_directory(database_path: Path, *, create: bool) -> Path:
    folder = database_path.parent / _BACKUP_DIRNAME
    if folder.exists():
        if _is_reparse_point(folder) or not folder.is_dir():
            raise DatabasePathError("Backup directory must be a regular local directory.")
    elif create:
        folder.mkdir(mode=0o700, parents=False, exist_ok=False)
    else:
        return folder
    return folder.resolve(strict=True)


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _atomic_json(path: Path, document: dict) -> None:
    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=path.parent,
            prefix=f".{path.name}-", suffix=".tmp", delete=False,
        ) as stream:
            json.dump(document, stream, sort_keys=True, separators=(",", ":"))
            stream.flush()
            os.fsync(stream.fileno())
            temp_path = Path(stream.name)
        os.replace(temp_path, path)
    except OSError as exc:
        if temp_path is not None:
            temp_path.unlink(missing_ok=True)
        raise BackupError("Backup metadata could not be published safely.") from exc


def _read_backup_metadata(path: Path, database_path: Path) -> dict:
    _reject_reparse_components(path)
    folder = _backup_directory(database_path, create=False)
    # The path's parent must be the controlled backup folder for this database.
    if path.parent.resolve(strict=True) != folder:
        raise DatabasePathError("Backup must be inside the controlled local backup directory.")
    if _is_reparse_point(path) or not path.is_file() or path.suffix != ".sqlite":
        raise DatabasePathError("Backup path must name a regular application-managed SQLite file.")
    if not path.name.startswith(_BACKUP_PREFIX):
        raise DatabasePathError("Backup filename is not recognized.")
    metadata_path = path.with_suffix(".json")
    if _is_reparse_point(metadata_path) or not metadata_path.is_file() or metadata_path.stat().st_size > 16384:
        raise BackupError("Backup metadata is missing or unsafe.")
    try:
        metadata = json.loads(metadata_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise BackupError("Backup metadata is unreadable or malformed.") from exc
    if not isinstance(metadata, dict) or metadata.get("file") != path.name:
        raise BackupError("Backup metadata does not match this backup file.")
    required = {"backup_id", "created_at_utc", "size_bytes", "sha256", "schema_version", "integrity", "purpose", "protected"}
    if not required.issubset(metadata):
        raise BackupError("Backup metadata is incomplete.")
    if (not isinstance(metadata["backup_id"], str)
            or len(metadata["backup_id"]) != 32
            or any(char not in "0123456789abcdef" for char in metadata["backup_id"])):
        raise BackupError("Backup identifier is malformed.")
    if path.name != f"events-{metadata['backup_id']}.sqlite":
        raise BackupError("Backup filename or manifest size is invalid.")
    if type(metadata["size_bytes"]) is not int or metadata["size_bytes"] < 0:
        raise BackupError("Backup size metadata is malformed.")
    if (not isinstance(metadata["sha256"], str) or len(metadata["sha256"]) != 64
            or any(char not in "0123456789abcdef" for char in metadata["sha256"].lower())):
        raise BackupError("Backup checksum metadata is malformed.")
    if type(metadata["schema_version"]) is not int or metadata["schema_version"] < 0:
        raise BackupError("Backup schema version metadata is malformed.")
    if (not isinstance(metadata["created_at_utc"], str)
            or not isinstance(metadata["purpose"], str) or metadata["purpose"] not in _BACKUP_PURPOSES):
        raise BackupError("Backup descriptive metadata is malformed.")
    if metadata["integrity"] != "ok" or type(metadata["protected"]) is not bool:
        raise BackupError("Backup verification metadata is malformed.")
    if metadata["purpose"] in {"pre-migration", "pre-restore"} and not metadata["protected"]:
        raise BackupError("Pre-migration and pre-restore backups must remain protected.")
    try:
        parsed_created = datetime.fromisoformat(metadata["created_at_utc"])
    except ValueError as exc:
        raise BackupError("Backup creation time is malformed.") from exc
    if parsed_created.tzinfo is None or parsed_created.utcoffset() != timedelta(0):
        raise BackupError("Backup creation time must be UTC.")
    return metadata


def _write_backup(source: sqlite3.Connection, database_path: Path, *, purpose: str, protected: bool) -> BackupInfo:
    if purpose not in _BACKUP_PURPOSES:
        raise BackupError("Backup purpose is not an approved non-sensitive label.")
    if purpose in {"pre-migration", "pre-restore"} and protected is not True:
        raise BackupError("Pre-migration and pre-restore backups must be protected.")
    folder = _backup_directory(database_path, create=True)
    backup_id = uuid.uuid4().hex
    filename = f"{_BACKUP_PREFIX}{backup_id}.sqlite"
    final_path = folder / filename
    staging_path = folder / f".{filename}.partial"
    manifest_path = final_path.with_suffix(".json")
    try:
        with closing(connect(staging_path, maintenance=True)) as target:
            source.backup(target, pages=256, sleep=0.05)
            integrity = target.execute("PRAGMA integrity_check").fetchone()[0]
            if integrity != "ok":
                raise BackupError("Backup integrity verification failed.")
            schema_version = target.execute("PRAGMA user_version").fetchone()[0]
        with staging_path.open("r+b") as stream:
            os.fsync(stream.fileno())
        size_bytes = staging_path.stat().st_size
        checksum = _sha256(staging_path)
        created_at = datetime.now(timezone.utc).isoformat()
        metadata = {
            "backup_id": backup_id,
            "created_at_utc": created_at,
            "file": filename,
            "size_bytes": size_bytes,
            "sha256": checksum,
            "schema_version": schema_version,
            "integrity": integrity,
            "purpose": purpose,
            "protected": bool(protected),
        }
        os.replace(staging_path, final_path)
        _atomic_json(manifest_path, metadata)
        info = _backup_info(final_path, metadata, verify=True)
        _validate_backup_schema(final_path, schema_version)
        return info
    except (OSError, sqlite3.Error, DatabaseError) as exc:
        staging_path.unlink(missing_ok=True)
        final_path.unlink(missing_ok=True)
        manifest_path.unlink(missing_ok=True)
        if isinstance(exc, DatabaseError):
            raise
        raise BackupError("Local database backup could not be completed.") from exc


def _backup_info(path: Path, metadata: dict, *, verify: bool) -> BackupInfo:
    checks_ok = path.stat().st_size == metadata["size_bytes"]
    checks_ok = checks_ok and _has_sqlite_header(path)
    if verify:
        checks_ok = checks_ok and _sha256(path) == metadata["sha256"]
        if not checks_ok:
            raise BackupError("Backup size, file type or SHA-256 checksum does not match its metadata.")
        try:
            with closing(connect(path, readonly=True, maintenance=True)) as db:
                checks_ok = db.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
                actual_version = db.execute("PRAGMA user_version").fetchone()[0]
        except sqlite3.Error as exc:
            raise BackupError("Backup is corrupt or is not a readable SQLite database.") from exc
        checks_ok = checks_ok and actual_version == metadata["schema_version"]
    return BackupInfo(
        str(metadata["backup_id"]), path, str(metadata["created_at_utc"]),
        int(metadata["size_bytes"]), str(metadata["sha256"]),
        int(metadata["schema_version"]), str(metadata["integrity"]),
        str(metadata["purpose"]), bool(metadata["protected"]), bool(checks_ok),
    )


def _validate_backup_schema(path: Path, version: int) -> None:
    with closing(connect(path, readonly=True, maintenance=True)) as db:
        tables = _table_names(db)
        if version == 0:
            required = {"security_events"}
        elif version == 1:
            required = {"security_events", "db_migration_history", "db_audit"}
        elif version == 2:
            required = {"security_events", "db_migration_history", "db_audit", "users", "roles", "permissions", "user_roles", "role_permissions", "authentication_history", "sessions", "identity_state"}
        elif version == 3:
            required = {"security_events", "db_migration_history", "db_audit", "users", "roles", "permissions", "user_roles", "role_permissions", "authentication_history", "sessions", "identity_state", "devices", "device_identifiers", "device_policies", "device_policy_decisions", "device_activity", "monitoring_sessions", "network_flows"}
        elif version in (4, 5):
            required = {"security_events", "db_migration_history", "db_audit", "users", "roles", "permissions", "user_roles", "role_permissions", "authentication_history", "sessions", "identity_state", "devices", "device_identifiers", "device_policies", "device_policy_decisions", "device_activity", "monitoring_sessions", "network_flows", "intrusion_alerts", "alert_status_history", "alert_assignments", "alert_notes", "alert_notifications", "audit_records"}
        else:
            raise BackupError(f"Backup schema version {version} is not supported.")
        if version == 5:
            required.update({"maintenance_settings", "maintenance_history"})
        if db.execute("PRAGMA foreign_key_check").fetchone():
            raise BackupError("Broken backup relationships.")
        if not required.issubset(tables):
            raise BackupError("Backup does not contain the required database tables.")
        event_columns = {
            "id", "timestamp", "severity", "prediction", "attack_probability", "source_ip",
            "destination_ip", "source_port", "destination_port", "protocol", "flow_duration",
            "packet_count", "byte_count", "flow_id", "message",
        }
        if version >= 4:
            event_columns.update({"event_uid", "category", "rule_id", "event_source", "detection_method"})
        if version >= 5 and not {"source_ip","destination_ip","event_id","status"}.issubset(_columns(db, "intrusion_alerts")):
            raise BackupError("Missing alert evidence fields.")
        if not event_columns.issubset(_columns(db, "security_events")):
            raise BackupError("Backup security event schema is incompatible.")
        if version >= 1:
            history = {row[0] for row in db.execute("SELECT version FROM db_migration_history")}
            if any(required_version not in history for required_version in range(1, version + 1)):
                raise BackupError("Backup migration history is incomplete.")


def _migration_checksum() -> str:
    statement = "event schema; timestamp index; migration ledger; audit foundation"
    return hashlib.sha256(statement.encode("utf-8")).hexdigest()


def _identity_migration_checksum() -> str:
    statement = "normalized local users; role permission catalog; authentication history; hashed revocable sessions"
    return hashlib.sha256(statement.encode("utf-8")).hexdigest()


def _device_network_migration_checksum() -> str:
    statement = "device inventory and hashed identifiers; explicit application policies and decisions; monitoring sessions and payload-free flow metadata"
    return hashlib.sha256(statement.encode("utf-8")).hexdigest()


def _security_operations_migration_checksum() -> str:
    statement = "security event metadata; normalized alert lifecycle and history; notification ledger; authorized audit queries"
    return hashlib.sha256(statement.encode("utf-8")).hexdigest()


def _table_names(db: sqlite3.Connection) -> set[str]:
    return {row[0] for row in db.execute(
        "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'")}


def _columns(db: sqlite3.Connection, table: str) -> set[str]:
    escaped = table.replace('"', '""')
    return {row[1] for row in db.execute(f'PRAGMA table_info("{escaped}")')}


def _apply_v1(db: sqlite3.Connection) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS security_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        timestamp TEXT NOT NULL, severity TEXT NOT NULL, prediction TEXT NOT NULL,
        attack_probability REAL, source_ip TEXT NOT NULL, destination_ip TEXT NOT NULL,
        source_port INTEGER, destination_port INTEGER, protocol TEXT NOT NULL,
        flow_duration REAL NOT NULL, packet_count INTEGER NOT NULL, byte_count INTEGER NOT NULL,
        flow_id TEXT NOT NULL, message TEXT NOT NULL)""")
    required_event_columns = {
        "id", "timestamp", "severity", "prediction", "attack_probability", "source_ip",
        "destination_ip", "source_port", "destination_port", "protocol", "flow_duration",
        "packet_count", "byte_count", "flow_id", "message",
    }
    if not required_event_columns.issubset(_columns(db, "security_events")):
        raise MigrationError("Existing security_events table is not compatible with the supported event schema.")
    db.execute("CREATE INDEX IF NOT EXISTS idx_security_events_timestamp ON security_events(timestamp DESC, id DESC)")
    db.execute("""CREATE TABLE IF NOT EXISTS db_migration_history (
        version INTEGER PRIMARY KEY CHECK(version > 0),
        name TEXT NOT NULL,
        applied_at_utc TEXT NOT NULL,
        checksum TEXT NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS db_audit (
        id INTEGER PRIMARY KEY,
        timestamp TEXT NOT NULL,
        action TEXT NOT NULL CHECK(length(action) > 0),
        affected INTEGER NOT NULL CHECK(affected >= 0),
        details TEXT)""")
    if "details" not in _columns(db, "db_audit"):
        db.execute("ALTER TABLE db_audit ADD COLUMN details TEXT")
    db.execute(
        "INSERT INTO db_migration_history(version,name,applied_at_utc,checksum) VALUES (?,?,?,?)",
        (1, "desktop_database_foundation", datetime.now(timezone.utc).isoformat(), _migration_checksum()),
    )
    db.execute("PRAGMA user_version=1")


def _apply_v2(db: sqlite3.Connection) -> None:
    """Add identity and authorization primitives without importing credentials."""
    statements = [
        """CREATE TABLE users (
            user_id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL,
            normalized_username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            status TEXT NOT NULL DEFAULT 'active' CHECK(status IN ('active','inactive','locked')),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            last_login_at_utc TEXT,
            password_changed_at_utc TEXT NOT NULL,
            failed_login_count INTEGER NOT NULL DEFAULT 0 CHECK(failed_login_count >= 0),
            locked_until_utc TEXT,
            session_version INTEGER NOT NULL DEFAULT 0 CHECK(session_version >= 0)
        )""",
        "CREATE INDEX idx_users_status ON users(status, normalized_username)",
        """CREATE TABLE roles (
            role_id INTEGER PRIMARY KEY,
            role_key TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL
        )""",
        """CREATE TABLE permissions (
            permission_id INTEGER PRIMARY KEY,
            permission_key TEXT NOT NULL UNIQUE,
            description TEXT NOT NULL
        )""",
        """CREATE TABLE user_roles (
            user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            role_id INTEGER NOT NULL REFERENCES roles(role_id) ON DELETE RESTRICT,
            granted_at_utc TEXT NOT NULL,
            granted_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            PRIMARY KEY(user_id, role_id)
        )""",
        "CREATE INDEX idx_user_roles_role ON user_roles(role_id)",
        """CREATE TABLE role_permissions (
            role_id INTEGER NOT NULL REFERENCES roles(role_id) ON DELETE CASCADE,
            permission_id INTEGER NOT NULL REFERENCES permissions(permission_id) ON DELETE CASCADE,
            PRIMARY KEY(role_id, permission_id)
        )""",
        """CREATE TABLE authentication_history (
            authentication_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            normalized_username TEXT NOT NULL,
            occurred_at_utc TEXT NOT NULL,
            outcome TEXT NOT NULL CHECK(outcome IN ('success','failure','locked')),
            reason_code TEXT NOT NULL
        )""",
        "CREATE INDEX idx_auth_history_time ON authentication_history(occurred_at_utc DESC)",
        "CREATE INDEX idx_auth_history_user_time ON authentication_history(user_id, occurred_at_utc DESC)",
        """CREATE TABLE sessions (
            session_id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL REFERENCES users(user_id) ON DELETE CASCADE,
            token_hash TEXT NOT NULL UNIQUE,
            created_at_utc TEXT NOT NULL,
            last_activity_at_utc TEXT NOT NULL,
            expires_at_utc TEXT NOT NULL,
            reauthenticated_at_utc TEXT NOT NULL,
            revoked_at_utc TEXT,
            user_session_version INTEGER NOT NULL CHECK(user_session_version >= 0),
            CHECK(expires_at_utc > created_at_utc)
        )""",
        "CREATE INDEX idx_sessions_user_active ON sessions(user_id, revoked_at_utc, expires_at_utc)",
        """CREATE TABLE identity_state (
            singleton INTEGER PRIMARY KEY CHECK(singleton = 1),
            active_source TEXT NOT NULL CHECK(active_source IN ('legacy','database')),
            activated_at_utc TEXT,
            credential_backup_name TEXT
        )""",
        "INSERT INTO identity_state(singleton,active_source) VALUES (1,'legacy')",
    ]
    for statement in statements:
        db.execute(statement)
    roles = {
        "administrator": "Full application administration",
        "security_analyst": "Review events, alerts and network metadata",
        "standard_user": "Use the standard protected workspace",
        "auditor": "Read-only access to security and audit information",
    }
    permission_descriptions = {
        "dashboard.view": "View the dashboard",
        "events.view": "View security events",
        "alerts.manage": "Manage security alerts",
        "alerts.view": "View security alerts",
        "devices.view": "View devices",
        "device_policies.manage": "Manage device policies",
        "network_metadata.view": "View network metadata",
        "network.capture.manage": "Start and stop network monitoring",
        "ids.manage": "Start and stop intrusion detection analysis",
        "workspace.manage": "Manage the approved application workspace",
        "website_filter.manage": "Manage local website filtering",
        "email_alerts.manage": "Manage alert email settings",
        "usb_policy.manage": "Manage approved device policy",
        "audit.view": "View audit records",
        "users.manage": "Manage users and account status",
        "roles.manage": "Assign roles and manage authorization",
        "database.health.view": "View database health",
        "database.backup.create": "Create a local database backup",
        "database.retention.preview": "Preview backup retention",
        "database.retention.apply": "Apply an explicitly confirmed retention plan",
        "database.maintenance": "Initiate controlled offline maintenance recovery",
    }
    db.executemany("INSERT INTO roles(role_key,description) VALUES (?,?)", roles.items())
    db.executemany("INSERT INTO permissions(permission_key,description) VALUES (?,?)", permission_descriptions.items())
    grants = {
        "administrator": tuple(permission_descriptions),
        "security_analyst": ("dashboard.view", "events.view", "alerts.view", "alerts.manage", "devices.view", "network_metadata.view", "network.capture.manage", "ids.manage", "database.health.view"),
        "standard_user": ("dashboard.view", "workspace.manage"),
        "auditor": ("dashboard.view", "events.view", "alerts.view", "devices.view", "network_metadata.view", "audit.view", "database.health.view"),
    }
    for role, permission_keys in grants.items():
        db.executemany("""INSERT INTO role_permissions(role_id,permission_id)
            SELECT r.role_id,p.permission_id FROM roles r,permissions p
            WHERE r.role_key=? AND p.permission_key=?""", ((role, key) for key in permission_keys))
    db.execute("""INSERT INTO db_migration_history(version,name,applied_at_utc,checksum)
        VALUES (2,?,?,?)""", ("identity_rbac_sessions", datetime.now(timezone.utc).isoformat(), _identity_migration_checksum()))
    db.execute("PRAGMA user_version=2")


def _apply_v3(db: sqlite3.Connection) -> None:
    """Add device policy and payload-free monitoring metadata tables."""
    statements = [
        """CREATE TABLE devices (
            device_id INTEGER PRIMARY KEY AUTOINCREMENT,
            classification TEXT NOT NULL DEFAULT 'unknown' CHECK(classification IN ('unknown','network_adapter','removable_storage','workstation','mobile','other')),
            display_name TEXT,
            trust_status TEXT NOT NULL DEFAULT 'untrusted' CHECK(trust_status IN ('untrusted','trusted')),
            restriction_status TEXT NOT NULL DEFAULT 'restricted' CHECK(restriction_status IN ('unrestricted','restricted','blocked')),
            connection_status TEXT NOT NULL DEFAULT 'disconnected' CHECK(connection_status IN ('connected','disconnected','unknown')),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            created_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        )""",
        "CREATE INDEX idx_devices_state_seen ON devices(connection_status, last_seen_at_utc DESC)",
        "CREATE INDEX idx_devices_classification ON devices(classification, trust_status, restriction_status)",
        """CREATE TABLE device_identifiers (
            identifier_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER NOT NULL REFERENCES devices(device_id) ON DELETE CASCADE,
            identifier_type TEXT NOT NULL CHECK(identifier_type IN ('windows_pnp','interface_guid','mac_address','application_id')),
            identifier_hash TEXT NOT NULL CHECK(length(identifier_hash)=64),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            UNIQUE(identifier_type, identifier_hash)
        )""",
        "CREATE INDEX idx_device_identifiers_device ON device_identifiers(device_id)",
        """CREATE TABLE device_policies (
            policy_id INTEGER PRIMARY KEY AUTOINCREMENT,
            policy_key TEXT NOT NULL UNIQUE CHECK(length(policy_key) BETWEEN 1 AND 100),
            target_type TEXT NOT NULL CHECK(target_type IN ('default','device','classification')),
            target_value TEXT NOT NULL CHECK(length(target_value) BETWEEN 1 AND 200),
            decision TEXT NOT NULL CHECK(decision IN ('allow','restrict','block')),
            priority INTEGER NOT NULL DEFAULT 100 CHECK(priority BETWEEN 0 AND 1000000),
            active INTEGER NOT NULL DEFAULT 1 CHECK(active IN (0,1)),
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            created_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            updated_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        )""",
        "CREATE INDEX idx_device_policies_match ON device_policies(active, target_type, target_value, priority DESC)",
        """CREATE TABLE device_policy_decisions (
            decision_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            policy_id INTEGER REFERENCES device_policies(policy_id) ON DELETE SET NULL,
            result TEXT NOT NULL CHECK(result IN ('allow','restrict','block')),
            reason_code TEXT NOT NULL CHECK(length(reason_code) BETWEEN 1 AND 100),
            enforcement_status TEXT NOT NULL DEFAULT 'application_recorded' CHECK(enforcement_status IN ('application_recorded','os_enforced','not_enforced')),
            decided_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL
        )""",
        "CREATE INDEX idx_device_policy_decisions_device_time ON device_policy_decisions(device_id, decided_at_utc DESC)",
        "CREATE INDEX idx_device_policy_decisions_policy_time ON device_policy_decisions(policy_id, decided_at_utc DESC)",
        """CREATE TABLE device_activity (
            activity_id INTEGER PRIMARY KEY AUTOINCREMENT,
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            activity_type TEXT NOT NULL CHECK(activity_type IN ('registered','connected','disconnected','trust_changed','restriction_changed','policy_decision')),
            occurred_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json))
        )""",
        "CREATE INDEX idx_device_activity_device_time ON device_activity(device_id, occurred_at_utc DESC)",
        "CREATE INDEX idx_device_activity_time ON device_activity(occurred_at_utc DESC)",
        """CREATE TABLE monitoring_sessions (
            monitoring_session_id TEXT PRIMARY KEY CHECK(length(monitoring_session_id) BETWEEN 1 AND 64),
            device_id INTEGER REFERENCES devices(device_id) ON DELETE SET NULL,
            interface_hash TEXT CHECK(interface_hash IS NULL OR length(interface_hash)=64),
            interface_label TEXT,
            started_at_utc TEXT NOT NULL,
            ended_at_utc TEXT,
            status TEXT NOT NULL CHECK(status IN ('starting','running','stopped','failed')),
            stop_reason TEXT,
            packet_count INTEGER NOT NULL DEFAULT 0 CHECK(packet_count >= 0),
            flow_count INTEGER NOT NULL DEFAULT 0 CHECK(flow_count >= 0),
            dropped_flow_count INTEGER NOT NULL DEFAULT 0 CHECK(dropped_flow_count >= 0),
            error_code TEXT,
            started_by INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            CHECK(ended_at_utc IS NULL OR ended_at_utc >= started_at_utc)
        )""",
        "CREATE INDEX idx_monitoring_sessions_started ON monitoring_sessions(started_at_utc DESC)",
        "CREATE INDEX idx_monitoring_sessions_status ON monitoring_sessions(status, started_at_utc DESC)",
        """CREATE TABLE network_flows (
            flow_id TEXT PRIMARY KEY CHECK(length(flow_id) BETWEEN 1 AND 64),
            monitoring_session_id TEXT NOT NULL REFERENCES monitoring_sessions(monitoring_session_id) ON DELETE CASCADE,
            source_ip TEXT NOT NULL CHECK(length(source_ip) BETWEEN 1 AND 45),
            destination_ip TEXT NOT NULL CHECK(length(destination_ip) BETWEEN 1 AND 45),
            source_port INTEGER CHECK(source_port IS NULL OR source_port BETWEEN 0 AND 65535),
            destination_port INTEGER CHECK(destination_port IS NULL OR destination_port BETWEEN 0 AND 65535),
            protocol TEXT NOT NULL CHECK(length(protocol) BETWEEN 1 AND 32),
            packet_count INTEGER NOT NULL CHECK(packet_count > 0),
            byte_count INTEGER NOT NULL CHECK(byte_count >= 0),
            first_seen_at_utc TEXT NOT NULL,
            last_seen_at_utc TEXT NOT NULL,
            duration_seconds REAL NOT NULL CHECK(duration_seconds >= 0),
            event_id INTEGER REFERENCES security_events(id) ON DELETE SET NULL,
            CHECK(last_seen_at_utc >= first_seen_at_utc)
        )""",
        "CREATE INDEX idx_network_flows_session_first ON network_flows(monitoring_session_id, first_seen_at_utc DESC)",
        "CREATE INDEX idx_network_flows_source_first ON network_flows(source_ip, first_seen_at_utc DESC)",
        "CREATE INDEX idx_network_flows_destination_first ON network_flows(destination_ip, first_seen_at_utc DESC)",
        "CREATE INDEX idx_network_flows_protocol_first ON network_flows(protocol, first_seen_at_utc DESC)",
        "INSERT INTO permissions(permission_key,description) VALUES ('devices.register','Register observed devices'),('devices.status.manage','Change device trust and restriction status')",
        "INSERT INTO role_permissions(role_id,permission_id) SELECT r.role_id,p.permission_id FROM roles r,permissions p WHERE r.role_key='administrator' AND p.permission_key IN ('devices.register','devices.status.manage')",
        "INSERT INTO role_permissions(role_id,permission_id) SELECT r.role_id,p.permission_id FROM roles r,permissions p WHERE r.role_key='security_analyst' AND p.permission_key='devices.register'",
    ]
    for statement in statements:
        db.execute(statement)
    now = datetime.now(timezone.utc).isoformat(timespec="seconds")
    db.execute("INSERT INTO device_policies(policy_key,target_type,target_value,decision,priority,active,created_at_utc,updated_at_utc) VALUES (?,?,?,?,?,?,?,?)",
               ("default_unknown_restrict", "default", "*", "restrict", 0, 1, now, now))
    db.execute("""INSERT INTO db_migration_history(version,name,applied_at_utc,checksum)
        VALUES (3,?,?,?)""", ("device_network_metadata", datetime.now(timezone.utc).isoformat(), _device_network_migration_checksum()))
    db.execute("PRAGMA user_version=3")


def _apply_v4(db: sqlite3.Connection) -> None:
    """Extend existing events and add normalized alert and notification history."""
    additions = {
        "event_uid": "TEXT", "category": "TEXT NOT NULL DEFAULT 'network'",
        "event_source": "TEXT NOT NULL DEFAULT 'legacy'", "rule_id": "TEXT",
        "device_id": "INTEGER REFERENCES devices(device_id) ON DELETE SET NULL",
        "monitoring_session_id": "TEXT REFERENCES monitoring_sessions(monitoring_session_id) ON DELETE SET NULL",
        "network_flow_id": "TEXT REFERENCES network_flows(flow_id) ON DELETE SET NULL",
        "detection_method": "TEXT NOT NULL DEFAULT 'legacy'",
    }
    columns = _columns(db, "security_events")
    for name, declaration in additions.items():
        if name not in columns:
            db.execute(f'ALTER TABLE security_events ADD COLUMN "{name}" {declaration}')
    db.execute("UPDATE security_events SET event_uid='legacy-' || id WHERE event_uid IS NULL")
    db.execute("CREATE UNIQUE INDEX IF NOT EXISTS idx_security_events_uid ON security_events(event_uid)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_security_events_category_time ON security_events(category,timestamp DESC,id DESC)")
    db.execute("CREATE INDEX IF NOT EXISTS idx_security_events_severity_time ON security_events(severity,timestamp DESC,id DESC)")
    statements = """
        CREATE TABLE intrusion_alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            event_id INTEGER REFERENCES security_events(id) ON DELETE RESTRICT,
            dedupe_key TEXT NOT NULL UNIQUE CHECK(length(dedupe_key) BETWEEN 1 AND 200),
            source_type TEXT NOT NULL DEFAULT 'event' CHECK(source_type IN ('event','rule','manual')),
            rule_id TEXT,
            severity TEXT NOT NULL CHECK(severity IN ('low','medium','high','critical')),
            title TEXT NOT NULL CHECK(length(title) BETWEEN 1 AND 200),
            description TEXT NOT NULL DEFAULT '',
            status TEXT NOT NULL DEFAULT 'new' CHECK(status IN ('new','acknowledged','investigation','resolved','false_positive')),
            assigned_to INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            created_at_utc TEXT NOT NULL,
            updated_at_utc TEXT NOT NULL,
            resolution_reason TEXT
        );
        CREATE INDEX idx_intrusion_alert_status_time ON intrusion_alerts(status,created_at_utc DESC);
        CREATE INDEX idx_intrusion_alert_severity_time ON intrusion_alerts(severity,created_at_utc DESC);
        CREATE TABLE alert_status_history (
            history_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            old_status TEXT,
            new_status TEXT NOT NULL CHECK(new_status IN ('new','acknowledged','investigation','resolved','false_positive')),
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL,
            reason TEXT
        );
        CREATE INDEX idx_alert_history_alert_time ON alert_status_history(alert_id,occurred_at_utc DESC);
        CREATE TABLE alert_assignments (
            assignment_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            assigned_to INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL
        );
        CREATE INDEX idx_alert_assignment_alert_time ON alert_assignments(alert_id,occurred_at_utc DESC);
        CREATE TABLE alert_notes (
            note_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            occurred_at_utc TEXT NOT NULL,
            note TEXT NOT NULL CHECK(length(note) BETWEEN 1 AND 4000)
        );
        CREATE INDEX idx_alert_notes_alert_time ON alert_notes(alert_id,occurred_at_utc DESC);
        CREATE TABLE alert_notifications (
            notification_id INTEGER PRIMARY KEY AUTOINCREMENT,
            alert_id INTEGER NOT NULL REFERENCES intrusion_alerts(alert_id) ON DELETE RESTRICT,
            channel TEXT NOT NULL CHECK(channel IN ('email','in_app')),
            requested_at_utc TEXT NOT NULL,
            attempted_at_utc TEXT,
            delivery_status TEXT NOT NULL CHECK(delivery_status IN ('queued','attempted','accepted','confirmed','failed','skipped')),
            attempt_count INTEGER NOT NULL DEFAULT 0 CHECK(attempt_count BETWEEN 0 AND 3),
            diagnostic_code TEXT,
            dedupe_key TEXT NOT NULL UNIQUE
        );
        CREATE INDEX idx_alert_notifications_alert_time ON alert_notifications(alert_id,requested_at_utc DESC);
        CREATE TABLE audit_records (
            audit_id INTEGER PRIMARY KEY AUTOINCREMENT,
            occurred_at_utc TEXT NOT NULL,
            actor_user_id INTEGER REFERENCES users(user_id) ON DELETE SET NULL,
            action TEXT NOT NULL CHECK(length(action) BETWEEN 1 AND 100),
            object_type TEXT NOT NULL CHECK(length(object_type) BETWEEN 1 AND 80),
            object_id TEXT,
            outcome TEXT NOT NULL CHECK(outcome IN ('success','denied','failure')),
            details_json TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(details_json))
        );
        CREATE INDEX idx_audit_time ON audit_records(occurred_at_utc DESC,audit_id DESC);
        CREATE INDEX idx_audit_actor_time ON audit_records(actor_user_id,occurred_at_utc DESC);
        CREATE INDEX idx_audit_object ON audit_records(object_type,object_id,occurred_at_utc DESC);
    """
    for statement in statements.split(";"):
        if statement.strip():
            db.execute(statement)
    db.execute("""CREATE TRIGGER trg_db_audit_to_audit_records AFTER INSERT ON db_audit BEGIN
        INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,object_id,outcome,details_json)
        VALUES(NEW.timestamp,CASE WHEN json_valid(NEW.details) THEN json_extract(NEW.details,'$.user_id') ELSE NULL END,
               substr(NEW.action,1,100),'application_operation',CAST(NEW.affected AS TEXT),
               CASE WHEN lower(NEW.action) LIKE '%denied%' THEN 'denied'
                    WHEN lower(NEW.action) LIKE '%failure%' THEN 'failure' ELSE 'success' END,'{}');
    END""")
    db.execute("""CREATE TRIGGER trg_security_event_audit AFTER INSERT ON security_events BEGIN
        INSERT INTO audit_records(occurred_at_utc,action,object_type,object_id,outcome,details_json)
        VALUES(NEW.timestamp,'security_event.record','security_event',CAST(NEW.id AS TEXT),'success',
               json_object('category',NEW.category,'source',NEW.event_source,'method',NEW.detection_method,'rule_id',NEW.rule_id));
    END""")
    descriptions = {
        "alerts.acknowledge": "Acknowledge a security alert", "alerts.assign": "Assign a security alert",
        "alerts.investigate": "Add alert investigation notes", "alerts.resolve": "Resolve security alerts",
        "alerts.false_positive": "Mark alerts as false positives", "notifications.manage": "Manage notification settings",
    }
    db.executemany("INSERT INTO permissions(permission_key,description) VALUES (?,?)", descriptions.items())
    for role in ("administrator", "security_analyst"):
        db.execute("INSERT OR IGNORE INTO role_permissions(role_id,permission_id) SELECT r.role_id,p.permission_id FROM roles r,permissions p WHERE r.role_key=? AND p.permission_key LIKE 'alerts.%'", (role,))
    db.execute("INSERT OR IGNORE INTO role_permissions(role_id,permission_id) SELECT r.role_id,p.permission_id FROM roles r,permissions p WHERE r.role_key='administrator' AND p.permission_key='notifications.manage'")
    db.execute("INSERT INTO db_migration_history(version,name,applied_at_utc,checksum) VALUES (4,?,?,?)",
               ("security_events_alerts_audit", datetime.now(timezone.utc).isoformat(), _security_operations_migration_checksum()))
    db.execute("PRAGMA user_version=4")


def _apply_v5(db):
    # Older mirrors treated the affected-row count as the audit target.
    db.execute("DROP TRIGGER IF EXISTS trg_db_audit_to_audit_records")
    db.execute("""CREATE TRIGGER trg_db_audit_to_audit_records AFTER INSERT ON db_audit BEGIN
        INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,object_id,outcome,details_json)
        SELECT NEW.timestamp,(SELECT user_id FROM users WHERE user_id=coalesce(
                   json_extract(d,'$.actor_user_id'),json_extract(d,'$.user_id'))),
               substr(NEW.action,1,100),coalesce(json_extract(d,'$.object_type'),
                   CASE WHEN json_extract(d,'$.target_user_id') IS NOT NULL THEN 'user' ELSE 'application_operation' END),
               CAST(coalesce(json_extract(d,'$.object_id'),json_extract(d,'$.target_user_id'),
                   json_extract(d,'$.backup_id')) AS TEXT),
               CASE WHEN NEW.action LIKE '%denied%' OR json_extract(d,'$.outcome')='denied' THEN 'denied'
                    WHEN NEW.action LIKE '%fail%' OR NEW.action='authentication_locked'
                         OR json_extract(d,'$.outcome')='failure' THEN 'failure' ELSE 'success' END,'{}'
        FROM (SELECT CASE WHEN json_valid(NEW.details) THEN NEW.details ELSE '{}' END AS d);
    END""")
    db.execute("""CREATE TABLE maintenance_settings(
        id INTEGER PRIMARY KEY CHECK(id=1), backup_enabled INTEGER NOT NULL DEFAULT 0 CHECK(backup_enabled IN (0,1)),
        interval_hours INTEGER NOT NULL DEFAULT 24 CHECK(interval_hours BETWEEN 1 AND 8760),
        last_success TEXT, next_backup TEXT, last_failure TEXT,
        retention_days TEXT NOT NULL DEFAULT '{}' CHECK(json_valid(retention_days)),
        auto_cleanup INTEGER NOT NULL DEFAULT 0 CHECK(auto_cleanup IN (0,1)), next_cleanup TEXT)""")
    db.execute("INSERT INTO maintenance_settings(id) VALUES(1)")
    db.execute("""CREATE TABLE maintenance_history(
        id INTEGER PRIMARY KEY, occurred_at_utc TEXT NOT NULL, actor_id INTEGER REFERENCES users(user_id),
        operation TEXT NOT NULL, outcome TEXT NOT NULL, details TEXT NOT NULL CHECK(json_valid(details)))""")
    db.execute("CREATE INDEX maintenance_time ON maintenance_history(occurred_at_utc DESC)")
    db.execute("ALTER TABLE intrusion_alerts ADD COLUMN source_ip TEXT")
    db.execute("ALTER TABLE intrusion_alerts ADD COLUMN destination_ip TEXT")
    db.execute("CREATE INDEX alert_event ON intrusion_alerts(event_id)")
    db.execute("CREATE INDEX flow_event ON network_flows(event_id)")
    db.execute("INSERT INTO db_migration_history VALUES (5,?,?,?)",
               ("maintenance", datetime.now(timezone.utc).isoformat(),
                hashlib.sha256(b"scheduled backup and retention policies and history v5").hexdigest()))
    db.execute("PRAGMA user_version=5")


def initialize_database(path: str | Path) -> int:
    """Initialize or migrate a local database, backing up legacy data first."""
    database_path = _validate_db_path(path)
    if _maintenance_marker(database_path).exists():
        raise DatabaseError("Database is in offline maintenance; initialization is blocked.")
    database_path.parent.mkdir(parents=True, exist_ok=True)
    with _lock_for(database_path):
        if _maintenance_marker(database_path).exists():
            raise DatabaseError("Database is in offline maintenance; initialization is blocked.")
        was_existing = database_path.exists() and database_path.stat().st_size > 0
        db = connect(database_path, maintenance=True)
        backup_info: BackupInfo | None = None
        migration_started = False
        try:
            journal = db.execute("PRAGMA journal_mode").fetchone()[0].lower()
            if journal != "delete":
                raise MigrationError("Database uses WAL or another journal mode; offline maintenance conversion is required before migration.")
            db.execute("BEGIN IMMEDIATE")
            version = db.execute("PRAGMA user_version").fetchone()[0]
            source_version = version
            if version > CURRENT_SCHEMA_VERSION:
                raise MigrationError(f"Database schema version {version} is newer than supported version {CURRENT_SCHEMA_VERSION}.")
            tables = _table_names(db)
            legacy_versions: set[int] = set()
            if "db_schema_migrations" in tables:
                if "version" not in _columns(db, "db_schema_migrations"):
                    raise MigrationError("Legacy schema migration marker is malformed.")
                legacy_versions = {int(row[0]) for row in db.execute("SELECT version FROM db_schema_migrations")}
                if any(value > CURRENT_SCHEMA_VERSION or value < 1 for value in legacy_versions):
                    raise MigrationError("Database contains an unknown legacy schema version.")
            history_versions: set[int] = set()
            if "db_migration_history" in tables:
                if "version" not in _columns(db, "db_migration_history"):
                    raise MigrationError("Migration history table is malformed.")
                history_versions = {int(row[0]) for row in db.execute("SELECT version FROM db_migration_history")}
            if version == 0 and history_versions:
                raise MigrationError("PRAGMA user_version and migration history disagree; refusing an unsafe migration.")
            if version and history_versions != set(range(1, version + 1)):
                raise MigrationError("PRAGMA user_version and migration history disagree; refusing an unsafe migration.")
            if legacy_versions and max(legacy_versions) > version and version != 0:
                raise MigrationError("Legacy schema marker conflicts with the current schema version.")
            if version < CURRENT_SCHEMA_VERSION:
                if was_existing:
                    # Reserve SQLite's writer slot before taking the snapshot.
                    # A separate reader connection can still perform online backup.
                    try:
                        with closing(connect(database_path, maintenance=True)) as backup_source:
                            backup_info = _write_backup(backup_source, database_path,
                                                        purpose="pre-migration", protected=True)
                    except DatabaseError as exc:
                        raise MigrationError("Pre-migration backup could not be verified; no schema changes were applied.") from exc
                # Earlier manager versions marked schema 1 before creating the
                # ledger. That marker identifies the compatible legacy event DB.
                if version == 0 and legacy_versions and max(legacy_versions) != 1:
                    raise MigrationError("Legacy schema version cannot be migrated safely.")
                migration_started = True
                if version == 0:
                    _apply_v1(db)
                    version = 1
                if version == 1:
                    _apply_v2(db)
                    version = 2
                if version == 2:
                    _apply_v3(db)
                    version = 3
                if version == 3:
                    _apply_v4(db)
                    version = 4
                if version == 4:
                    _apply_v5(db)
                db.execute(
                    "INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                    (datetime.now(timezone.utc).isoformat(), "migration" if was_existing else "initialization", 0,
                     json.dumps({"from": source_version if was_existing else None, "to": CURRENT_SCHEMA_VERSION,
                                 "pre_migration_backup": backup_info.path.name if backup_info else None}, sort_keys=True)),
                )
            db.commit()
            return CURRENT_SCHEMA_VERSION
        except (sqlite3.Error, DatabaseError) as exc:
            if db.in_transaction:
                db.rollback()
            if migration_started and was_existing and "db_audit" in _table_names(db):
                try:
                    columns = _columns(db, "db_audit")
                    if {"timestamp", "action", "affected"}.issubset(columns):
                        db.execute("BEGIN IMMEDIATE")
                        if "details" in columns:
                            db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                                       (datetime.now(timezone.utc).isoformat(), "migration_failure", 0,
                                        json.dumps({"error_type": type(exc).__name__}, sort_keys=True)))
                        else:
                            db.execute("INSERT INTO db_audit(timestamp,action,affected) VALUES (?,?,?)",
                                       (datetime.now(timezone.utc).isoformat(), "migration_failure", 0))
                        db.commit()
                except sqlite3.Error:
                    db.rollback()
                    logger.warning("Migration failure could not be added to the existing database audit table.")
            if isinstance(exc, DatabaseError):
                raise
            raise MigrationError("Database migration failed and was rolled back.") from exc
        finally:
            db.close()


class DatabaseManager:
    """Local event database administration; never exports to selected storage."""

    def __init__(self, store):
        self.store = store
        self.database_path = _validate_db_path(store.database_path)

    def initialize(self) -> None:
        self.store.initialize()

    def search(self, query: str = "", limit: int = 100, offset: int = 0):
        if type(limit) is not int or not 1 <= limit <= 500 or type(offset) is not int or offset < 0:
            raise ValueError("Invalid page bounds")
        if not isinstance(query, str) or len(query) > 200:
            raise ValueError("Invalid search")
        self.initialize()
        with database_connection(self.database_path) as db:
            return db.execute("""SELECT id,timestamp,severity,prediction,source_ip,destination_ip,protocol,message
                FROM security_events
                WHERE instr(lower(severity || ' ' || prediction || ' ' || source_ip || ' ' || destination_ip || ' ' || protocol || ' ' || message),lower(?)) > 0 OR ? = ''
                ORDER BY timestamp DESC,id DESC LIMIT ? OFFSET ?""", (query, query, limit, offset)).fetchall()

    def health(self) -> dict:
        """Return the original dashboard contract: event count and integrity."""
        self.initialize()
        with database_connection(self.database_path) as db:
            return {"events": db.execute("SELECT count(*) FROM security_events").fetchone()[0],
                    "integrity": db.execute("PRAGMA quick_check").fetchone()[0]}

    def health_details(self) -> dict:
        """Return non-sensitive operational diagnostics for future DBMS views."""
        try:
            self.initialize()
            with database_connection(self.database_path) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                integrity = db.execute("PRAGMA quick_check").fetchone()[0]
                events = db.execute("SELECT count(*) FROM security_events").fetchone()[0]
                backups = self.list_backups(verify=True)
                verified = [item for item in backups if item.verified]
                result = {
                    "events": events,
                    "integrity": integrity,
                    "available": True,
                    "schema_version": version,
                    "database_size_bytes": self.database_path.stat().st_size,
                    "record_counts": {"security_events": events, "db_audit": db.execute("SELECT count(*) FROM db_audit").fetchone()[0],
                                      "intrusion_alerts": db.execute("SELECT count(*) FROM intrusion_alerts").fetchone()[0],
                                      "audit_records": db.execute("SELECT count(*) FROM audit_records").fetchone()[0]},
                    "backup_count": len(backups),
                    "latest_verified_backup_utc": max((item.created_at_utc for item in verified), default=None),
                    "migration_status": "current",
                    "recovery_status": "available" if verified else "no_verified_backup",
                    "diagnostic": None,
                }
                return result
        except (OSError, sqlite3.Error, DatabaseError) as exc:
            return {"events": 0, "integrity": "unavailable", "available": False,
                    "schema_version": None, "database_size_bytes": None, "record_counts": {},
                    "backup_count": 0, "latest_verified_backup_utc": None,
                    "migration_status": "error", "recovery_status": "unknown",
                    "diagnostic": str(exc)}

    def backup(self, *, purpose: str = "manual", protected: bool = False) -> Path:
        """Create a consistent verified local backup and return its SQLite path."""
        self.initialize()
        try:
            with database_connection(self.database_path) as source:
                info = _write_backup(source, self.database_path, purpose=purpose, protected=protected)
                source.execute("BEGIN IMMEDIATE")
                try:
                    source.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                                   (datetime.now(timezone.utc).isoformat(), "backup", 0,
                                    json.dumps({"backup_id": info.backup_id, "sha256": info.sha256}, sort_keys=True)))
                    source.commit()
                except sqlite3.Error:
                    source.rollback()
                    info.path.unlink(missing_ok=True)
                    info.path.with_suffix(".json").unlink(missing_ok=True)
                    raise
        except (OSError, sqlite3.Error, DatabaseError) as exc:
            try:
                self._audit("backup_failure", 0, {"error_type": type(exc).__name__})
            except (OSError, sqlite3.Error, DatabaseError):
                logger.warning("Backup failure could not be written to the database audit table.")
            if isinstance(exc, DatabaseError):
                raise
            raise BackupError("Local database backup failed.") from exc
        return info.path

    def list_backups(self, *, verify: bool = True) -> list[BackupInfo]:
        folder = _backup_directory(self.database_path, create=False)
        if not folder.exists():
            return []
        results = []
        for path in sorted(folder.glob(f"{_BACKUP_PREFIX}*.sqlite")):
            if not path.with_suffix(".json").exists():
                # A crash between data publication and manifest publication
                # leaves an incomplete file, which is never treated as a backup.
                continue
            metadata = _read_backup_metadata(path, self.database_path)
            info = _backup_info(path, metadata, verify=verify)
            if verify:
                _validate_backup_schema(path, info.schema_version)
            results.append(info)
        return sorted(results, key=lambda item: item.created_at_utc, reverse=True)

    def verify_backup(self, backup: str | Path) -> BackupInfo:
        if _maintenance_marker(self.database_path).exists():
            raise DatabaseError("Database is in offline maintenance; verification audit is blocked.")
        raw_path = Path(backup)
        _reject_reparse_components(raw_path)
        path = raw_path.resolve(strict=False)
        try:
            metadata = _read_backup_metadata(path, self.database_path)
            info = _backup_info(path, metadata, verify=True)
            if not info.verified:
                raise BackupError("Backup checksum, size, schema version or integrity check failed.")
            if info.schema_version > CURRENT_SCHEMA_VERSION:
                raise BackupError("Backup schema version is newer than this application supports.")
            _validate_backup_schema(path, info.schema_version)
        except BackupError as exc:
            self._audit_if_available("backup_verification", 0,
                                     {"result": "failed", "error_type": type(exc).__name__})
            raise
        self._audit_if_available("backup_verification", 0,
                                 {"backup_id": info.backup_id, "result": "verified"})
        return info

    def restore_backup(self, backup: str | Path, *, maintenance: bool = False) -> None:
        """Restore only in explicit offline maintenance; this operation is not in the GUI."""
        if maintenance is not True:
            raise RestoreError("Restore requires the application to be stopped and maintenance=True.")
        raw_source_path = Path(backup)
        _reject_reparse_components(raw_source_path)
        source_path = raw_source_path.resolve(strict=False)
        marker = _maintenance_marker(self.database_path)
        marker_created = False
        restore_attempted = False
        restore_outcome_recorded = False
        requested_backup_id = source_path.stem.removeprefix(_BACKUP_PREFIX)[:32]
        try:
            info = self.verify_backup(source_path)
            try:
                marker_fd = os.open(marker, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
            except FileExistsError as exc:
                raise RestoreError("Database maintenance is already active.") from exc
            os.close(marker_fd)
            marker_created = True
            with _lock_for(self.database_path):
                info = self._verify_backup_without_audit(source_path)
                if self.database_path.exists():
                    with closing(connect(self.database_path, maintenance=True)) as current:
                        safety = _write_backup(current, self.database_path,
                                               purpose="pre-restore", protected=True)
                else:
                    safety = None
                self._audit_if_available("restore_attempt", 0,
                                         {"backup_id": info.backup_id, "outcome": "started"})
                restore_attempted = True
                with tempfile.TemporaryDirectory(prefix=".restore-", dir=self.database_path.parent) as staging_dir:
                    stage = Path(staging_dir) / self.database_path.name
                    replaced = False
                    try:
                        shutil.copyfile(source_path, stage)
                        if _sha256(stage) != info.sha256:
                            raise RestoreError("Backup changed during restore.")
                        initialize_database(stage)
                        with database_connection(stage) as staged, staged:
                            staged.execute("UPDATE sessions SET revoked_at_utc=? WHERE revoked_at_utc IS NULL",
                                           (datetime.now(timezone.utc).isoformat(),))
                            staged.execute("UPDATE maintenance_settings SET backup_enabled=0,auto_cleanup=0,next_backup=NULL,next_cleanup=NULL")
                        _validate_restored_database(stage)
                        os.replace(stage, self.database_path)
                        replaced = True
                        _validate_restored_database(self.database_path)
                        self._audit_if_available("restore_outcome", 0,
                                                {"backup_id": info.backup_id, "outcome": "succeeded"})
                        restore_outcome_recorded = True
                    except Exception as exc:
                        stage.unlink(missing_ok=True)
                        if replaced and safety is not None:
                            rollback_stage = self.database_path.with_name(f".{self.database_path.name}.{uuid.uuid4().hex}.rollback")
                            shutil.copyfile(safety.path, rollback_stage)
                            os.replace(rollback_stage, self.database_path)
                            self._audit_if_available("restore_outcome", 0,
                                {"backup_id": info.backup_id, "outcome": "failed; previous database restored"})
                            restore_outcome_recorded = True
                        elif not restore_outcome_recorded:
                            self._audit_if_available("restore_outcome", 0,
                                {"backup_id": info.backup_id, "outcome": f"failed; {type(exc).__name__}"})
                            restore_outcome_recorded = True
                        raise RestoreError("Restore failed; the previous database was preserved or recovered.") from exc
            if safety is not None:
                # Safety copy remains protected as recovery evidence.
                pass
        except (BackupError, DatabasePathError, RestoreError) as exc:
            if (not restore_attempted and self.database_path.is_file()
                    and (marker_created or not marker.exists())):
                self._audit_if_available("restore_attempt", 0,
                    {"backup_id": requested_backup_id, "outcome": "rejected before staging"})
                self._audit_if_available("restore_outcome", 0,
                    {"backup_id": requested_backup_id, "outcome": f"failed; {type(exc).__name__}"})
            raise
        except (OSError, sqlite3.Error, DatabaseError) as exc:
            if (not restore_outcome_recorded and self.database_path.is_file()
                    and (marker_created or not marker.exists())):
                self._audit_if_available("restore_outcome", 0,
                    {"backup_id": requested_backup_id,
                     "outcome": f"failed; {type(exc).__name__}"})
            raise RestoreError("Offline restore could not be completed safely.") from exc
        finally:
            if marker_created:
                marker.unlink(missing_ok=True)

    def _verify_backup_without_audit(self, backup: Path) -> BackupInfo:
        metadata = _read_backup_metadata(backup, self.database_path)
        info = _backup_info(backup, metadata, verify=True)
        if not info.verified or info.schema_version > CURRENT_SCHEMA_VERSION:
            raise BackupError("Backup checksum, schema version or integrity check failed.")
        _validate_backup_schema(backup, info.schema_version)
        return info

    def _audit_if_available(self, action: str, affected: int, details: dict) -> bool:
        """Record an operation when a compatible audit table already exists.

        Restore verification must be able to run against a legacy database
        without migrating that database as a side effect.
        """
        if not self.database_path.is_file():
            return False
        with _lock_for(self.database_path), closing(connect(self.database_path, maintenance=True)) as db:
            if "db_audit" not in _table_names(db):
                return False
            columns = _columns(db, "db_audit")
            required = {"timestamp", "action", "affected"}
            if not required.issubset(columns):
                return False
            db.execute("BEGIN IMMEDIATE")
            if "details" in columns:
                db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                           (datetime.now(timezone.utc).isoformat(), action, affected,
                            json.dumps(details, sort_keys=True)))
            else:
                db.execute("INSERT INTO db_audit(timestamp,action,affected) VALUES (?,?,?)",
                           (datetime.now(timezone.utc).isoformat(), action, affected))
            db.commit()
            return True

    def retention_preview(self, *, max_age_days: int = 90, max_backups: int = 20,
                          minimum_verified: int = 1) -> RetentionPreview:
        self.initialize()
        if type(max_age_days) is not int or max_age_days < 1 or type(max_backups) is not int or max_backups < 1:
            raise ValueError("Retention age and count must be positive integers.")
        if type(minimum_verified) is not int or minimum_verified < 1:
            raise ValueError("At least one verified recovery copy must be retained.")
        backups = self.list_backups(verify=True)
        cutoff = datetime.now(timezone.utc) - timedelta(days=max_age_days)
        verified_kept = 0
        eligible: list[BackupInfo] = []
        retained: list[BackupInfo] = []
        reasons: list[str] = []
        for index, backup in enumerate(backups):
            timestamp = datetime.fromisoformat(backup.created_at_utc)
            old = timestamp < cutoff
            over_count = index >= max_backups
            keep_minimum = backup.verified and verified_kept < minimum_verified
            if backup.verified:
                verified_kept += 1
            if backup.protected or keep_minimum or not (old or over_count) or not backup.verified:
                retained.append(backup)
                if backup.protected:
                    reasons.append(f"Protected backup retained: {backup.path.name}")
                elif keep_minimum:
                    reasons.append(f"Minimum verified recovery copy retained: {backup.path.name}")
            else:
                eligible.append(backup)
        result = RetentionPreview(tuple(eligible), tuple(retained), tuple(reasons), minimum_verified)
        self._audit("retention_preview", 0, {
            "eligible": [item.path.name for item in eligible],
            "retained": len(retained),
            "minimum_verified": minimum_verified,
        })
        return result

    def apply_retention(self, preview: RetentionPreview, *, confirm: bool = False) -> tuple[Path, ...]:
        if confirm is not True:
            raise DatabaseError("Retention deletion requires explicit confirm=True.")
        if not isinstance(preview, RetentionPreview):
            raise TypeError("preview must be produced by retention_preview().")
        if type(preview.minimum_verified) is not int or preview.minimum_verified < 1:
            raise ValueError("Retention preview must retain at least one verified backup.")
        self.initialize()
        folder = _backup_directory(self.database_path, create=False)
        current = self.list_backups(verify=True)
        allowed = {item.path for item in current if not item.protected and item.verified}
        deletion_candidates = []
        for backup in preview.eligible:
            if _is_reparse_point(backup.path) or _is_reparse_point(backup.path.with_suffix(".json")):
                raise DatabasePathError("Retention cannot remove linked or reparse-point files.")
            path = backup.path.resolve(strict=True)
            if path.parent != folder or path not in allowed or _is_reparse_point(path):
                raise DatabasePathError("Retention candidate is outside the managed backup set.")
            if backup.protected:
                continue
            deletion_candidates.append(path)
        deletion_set = set(deletion_candidates)
        survivors = [item for item in current if item.verified and item.path not in deletion_set]
        if len(survivors) < preview.minimum_verified:
            raise DatabaseError("Retention would remove too many verified recovery copies.")
        self._audit("retention_attempt", 0, {"candidates": [path.name for path in deletion_candidates]})
        deleted = []
        try:
            for path in deletion_candidates:
                path.unlink()
                path.with_suffix(".json").unlink(missing_ok=True)
                deleted.append(path)
        except OSError as exc:
            self._audit("retention_outcome", len(deleted), {
                "result": "partial_failure", "deleted": [path.name for path in deleted],
                "error_type": type(exc).__name__,
            })
            raise DatabaseError("Retention stopped after a filesystem error; review remaining backups.") from exc
        self._audit("retention_outcome", len(deleted), {
            "result": "completed", "deleted": [path.name for path in deleted],
        })
        return tuple(deleted)

    def _audit(self, action: str, affected: int, details: dict) -> None:
        with database_connection(self.database_path) as db:
            db.execute("BEGIN IMMEDIATE")
            db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                       (datetime.now(timezone.utc).isoformat(), action, affected,
                        json.dumps(details, sort_keys=True)))
            db.commit()


def _validate_restored_database(path: Path) -> None:
    if not _has_sqlite_header(path):
        raise RestoreError("Restored file is not SQLite.")
    with closing(connect(path, readonly=True, maintenance=True)) as db:
        if db.execute("PRAGMA integrity_check").fetchone()[0] != "ok":
            raise RestoreError("Restored database failed integrity verification.")
        version = db.execute("PRAGMA user_version").fetchone()[0]
        tables = _table_names(db)
        required = {"security_events", "db_migration_history", "db_audit", "users", "roles", "permissions",
                    "user_roles", "role_permissions", "authentication_history", "sessions", "identity_state",
                    "devices", "device_identifiers", "device_policies", "device_policy_decisions",
                    "device_activity", "monitoring_sessions", "network_flows", "intrusion_alerts",
                    "alert_status_history", "alert_assignments", "alert_notes", "alert_notifications", "audit_records"}
        if version != CURRENT_SCHEMA_VERSION or not required.issubset(tables):
            raise RestoreError("Restored database schema is unsupported or incomplete.")
    try:
        _validate_backup_schema(path, version)
    except BackupError as exc:
        raise RestoreError("Restored database migration history is incomplete.") from exc
