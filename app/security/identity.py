"""Database-backed identities, RBAC and revocable desktop sessions.

Legacy accounts remain authoritative until the explicit credential migration
activates the database source. Password hashes are never returned by queries.
"""
from __future__ import annotations

from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import sqlite3
import tempfile
from typing import Iterable

from argon2 import PasswordHasher, extract_parameters
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.database.manager import DatabaseError, DatabaseManager, database_connection, initialize_database
from app.security.auth import (
    DEFAULT_ACCOUNT_STORE, LocalAccountStore, _valid_username,
)
from app.security.test_isolation import assert_safe_in_tests

_HASHER = PasswordHasher()
_DUMMY_PASSWORD_HASH = _HASHER.hash(secrets.token_urlsafe(32))
_USERNAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{2,63}$")
_ROLE_KEYS = {"administrator", "security_analyst", "standard_user", "auditor"}
_DEFAULT_ROLES = {
    "administrator", "security_analyst", "standard_user", "auditor",
}
_UTC = timezone.utc


class IdentityError(RuntimeError):
    """Base identity service error with safe, non-secret messages."""


class AuthenticationError(IdentityError):
    """Credentials or account state did not permit authentication."""


class AuthorizationError(IdentityError):
    """The current principal is not authorized for the requested action."""


class AccountError(IdentityError):
    """Account operation is invalid or conflicts with account policy."""


@dataclass(frozen=True)
class UserView:
    user_id: int
    username: str
    status: str
    created_at_utc: str
    updated_at_utc: str
    last_login_at_utc: str | None
    roles: tuple[str, ...]


@dataclass(frozen=True)
class LoginResult:
    authenticated: bool
    session: "IdentitySession | None" = None
    message: str = "Incorrect username or password."


@dataclass(frozen=True)
class IdentitySession:
    user_id: int
    username: str
    token: str = field(repr=False)
    created_at_utc: str = ""
    expires_at_utc: str = ""


def normalize_username(username: str) -> str:
    if not isinstance(username, str):
        raise AccountError("Username must be 3-64 safe characters.")
    value = username.strip()
    if not _USERNAME.fullmatch(value):
        raise AccountError("Username must be 3-64 safe characters.")
    return value.casefold()


def _now() -> datetime:
    return datetime.now(_UTC)


def _stamp(value: datetime | None = None) -> str:
    return (value or _now()).isoformat(timespec="seconds")


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def _dummy_password_check(password: str) -> None:
    try:
        _HASHER.verify(_DUMMY_PASSWORD_HASH, password)
    except (InvalidHashError, VerificationError, VerifyMismatchError):
        pass


class IdentityService:
    """Service layer enforcing authentication, RBAC and lifecycle controls."""

    def __init__(self, database_path: str | Path, *, inactivity_timeout: timedelta = timedelta(minutes=30),
                 maximum_lifetime: timedelta = timedelta(hours=12), max_failed_attempts: int = 5,
                 lockout_duration: timedelta = timedelta(minutes=10)) -> None:
        if inactivity_timeout <= timedelta(0) or maximum_lifetime <= timedelta(0):
            raise ValueError("Session timeouts must be positive.")
        if max_failed_attempts < 1 or lockout_duration <= timedelta(0):
            raise ValueError("Authentication limits must be positive.")
        self.database_path = assert_safe_in_tests(database_path, purpose="identity database")
        self.inactivity_timeout = inactivity_timeout
        self.maximum_lifetime = maximum_lifetime
        self.max_failed_attempts = max_failed_attempts
        self.lockout_duration = lockout_duration

    def initialize(self) -> None:
        initialize_database(self.database_path)

    def auth_source(self) -> str:
        """Read transition state without causing an automatic real-DB migration."""
        if not self.database_path.exists():
            return "legacy"
        try:
            with closing(sqlite3.connect(self.database_path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
                version = db.execute("PRAGMA user_version").fetchone()[0]
                if version < 2:
                    return "legacy"
                row = db.execute("SELECT active_source FROM identity_state WHERE singleton=1").fetchone()
                return row[0] if row and row[0] in {"legacy", "database"} else "unavailable"
        except (OSError, sqlite3.Error):
            return "unavailable"

    def login(self, username: str, password: str) -> LoginResult:
        """Database-source login; caller controls legacy transition routing."""
        try:
            normalized = normalize_username(username)
        except AccountError:
            # Use a stable internal key for rate-limiting malformed inputs.
            normalized = "invalid-" + hashlib.sha256(str(username).encode("utf-8", "replace")).hexdigest()[:32]
        if not isinstance(password, str) or not password:
            password = ""
        self.initialize()
        now = _now()
        now_text = _stamp(now)
        with database_connection(self.database_path) as db:
            with db:
                row = db.execute("""SELECT user_id,username,password_hash,status,failed_login_count,
                    locked_until_utc,session_version FROM users WHERE normalized_username=?""", (normalized,)).fetchone()
                user_id = row[0] if row else None
                if row and row[3] == "active" and row[5] and row[5] > now_text:
                    _dummy_password_check(password)
                    self._auth_record(db, user_id, normalized, now_text, "locked", "temporary_lockout")
                    return LoginResult(False)
                if row is None:
                    _dummy_password_check(password)
                    recent = db.execute("""SELECT count(*) FROM authentication_history
                        WHERE normalized_username=? AND outcome='failure' AND occurred_at_utc>=?""",
                        (normalized, _stamp(now - self.lockout_duration))).fetchone()[0]
                    reason = "rate_limited" if recent >= self.max_failed_attempts else "invalid_credentials"
                    self._auth_record(db, None, normalized, now_text,
                                      "locked" if reason == "rate_limited" else "failure", reason)
                    return LoginResult(False)
                valid = False
                if row[3] == "active":
                    try:
                        valid = _HASHER.verify(row[2], password)
                    except (InvalidHashError, VerificationError, VerifyMismatchError):
                        valid = False
                else:
                    _dummy_password_check(password)
                if not valid:
                    failures = int(row[4]) + 1
                    locked_until = _stamp(now + self.lockout_duration) if failures >= self.max_failed_attempts else None
                    db.execute("UPDATE users SET failed_login_count=?,locked_until_utc=?,updated_at_utc=?,"
                               "session_version=session_version+? WHERE user_id=?",
                               (failures, locked_until, now_text, 1 if locked_until else 0, user_id))
                    if locked_until:
                        self._revoke_sessions(db, user_id, now_text, "temporary_lockout")
                    self._auth_record(db, user_id, normalized, now_text,
                                      "locked" if locked_until else "failure",
                                      "inactive_or_invalid_credentials" if row[3] != "active" else "invalid_credentials")
                    return LoginResult(False)
                if _HASHER.check_needs_rehash(row[2]):
                    db.execute("UPDATE users SET password_hash=?,password_changed_at_utc=? WHERE user_id=?",
                               (_HASHER.hash(password), now_text, user_id))
                db.execute("""UPDATE users SET failed_login_count=0,locked_until_utc=NULL,
                    last_login_at_utc=?,updated_at_utc=? WHERE user_id=?""", (now_text, now_text, user_id))
                token = secrets.token_urlsafe(32)
                expires = _stamp(now + self.maximum_lifetime)
                db.execute("""INSERT INTO sessions(user_id,token_hash,created_at_utc,last_activity_at_utc,
                    expires_at_utc,reauthenticated_at_utc,user_session_version) VALUES (?,?,?,?,?,?,?)""",
                    (user_id, _token_hash(token), now_text, now_text, expires, now_text, row[6]))
                self._auth_record(db, user_id, normalized, now_text, "success", "authenticated")
                return LoginResult(True, IdentitySession(int(user_id), row[1], token, now_text, expires), "Signed in.")

    @staticmethod
    def _auth_record(db: sqlite3.Connection, user_id: int | None, normalized: str,
                     when: str, outcome: str, reason: str) -> None:
        db.execute("""INSERT INTO authentication_history(user_id,normalized_username,occurred_at_utc,outcome,reason_code)
            VALUES (?,?,?,?,?)""", (user_id, normalized[:64], when, outcome, reason))
        db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                   (when, f"authentication_{outcome}", 0,
                    json.dumps({"user_id": user_id, "reason": reason}, sort_keys=True)))

    def _session_row(self, db: sqlite3.Connection, session: IdentitySession,
                     *, touch: bool = True) -> sqlite3.Row | None:
        now = _now()
        row = db.execute("""SELECT s.session_id,s.created_at_utc,s.last_activity_at_utc,s.expires_at_utc,
            s.user_session_version,u.user_id,u.username,u.status,u.session_version
            FROM sessions s JOIN users u ON u.user_id=s.user_id
            WHERE s.token_hash=? AND s.revoked_at_utc IS NULL""", (_token_hash(session.token),)).fetchone()
        if row is None or row[5] != session.user_id or row[6] != session.username or row[7] != "active" or row[4] != row[8]:
            return None
        try:
            created = datetime.fromisoformat(row[1])
            last = datetime.fromisoformat(row[2])
            expires = datetime.fromisoformat(row[3])
        except ValueError:
            return None
        if now >= expires or now - created >= self.maximum_lifetime or now - last >= self.inactivity_timeout:
            revoked_at = _stamp(now)
            db.execute("UPDATE sessions SET revoked_at_utc=? WHERE session_id=?", (revoked_at, row[0]))
            reason = "maximum_lifetime" if now >= expires or now - created >= self.maximum_lifetime else "inactivity_timeout"
            db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                       (revoked_at, "session_expiration", 1,
                        json.dumps({"user_id": row[5], "reason": reason}, sort_keys=True)))
            return None
        if touch:
            db.execute("UPDATE sessions SET last_activity_at_utc=? WHERE session_id=?", (_stamp(now), row[0]))
        return row

    def has_permission(self, session: IdentitySession, permission: str, *, touch: bool = False) -> bool:
        if not isinstance(session, IdentitySession) or not isinstance(permission, str) or not permission:
            return False
        self.initialize()
        with database_connection(self.database_path) as db:
            with db:
                row = self._session_row(db, session, touch=touch)
                if row is None:
                    return False
                return db.execute("""SELECT 1 FROM sessions s JOIN user_roles ur ON ur.user_id=s.user_id
                    JOIN role_permissions rp ON rp.role_id=ur.role_id
                    JOIN permissions p ON p.permission_id=rp.permission_id
                    WHERE s.session_id=? AND p.permission_key=? LIMIT 1""",
                    (row[0], permission)).fetchone() is not None

    def require_permission(self, session: IdentitySession, permission: str) -> None:
        if not self.has_permission(session, permission):
            # Record the denied request without including a bearer token or input secrets.
            try:
                self.initialize()
                with database_connection(self.database_path) as db:
                    with db:
                        db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                                   (_stamp(), "authorization_denied", 0, json.dumps({
                                       "user_id": session.user_id if isinstance(session, IdentitySession) else None,
                                       "permission": permission if isinstance(permission, str) else "invalid",
                                   }, sort_keys=True)))
            except (DatabaseError, sqlite3.Error, OSError):
                pass
            raise AuthorizationError("Not authorized for this operation.")

    def session_is_valid(self, session: IdentitySession) -> bool:
        """Validate without extending the inactivity deadline."""
        self.initialize()
        with database_connection(self.database_path) as db:
            with db:
                return self._session_row(db, session, touch=False) is not None

    def logout(self, session: IdentitySession) -> bool:
        self.initialize()
        with database_connection(self.database_path) as db:
            with db:
                cursor = db.execute("UPDATE sessions SET revoked_at_utc=? WHERE token_hash=? AND revoked_at_utc IS NULL",
                                     (_stamp(), _token_hash(session.token)))
                db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                           (_stamp(), "session_logout", cursor.rowcount, json.dumps({"user_id": session.user_id})))
                return cursor.rowcount == 1

    def reauthenticate(self, session: IdentitySession, password: str) -> bool:
        """Mark a live session reauthenticated after verifying its password."""
        self.initialize()
        now = _stamp()
        with database_connection(self.database_path) as db:
            with db:
                row = self._session_row(db, session, touch=False)
                stored = db.execute("SELECT password_hash FROM users WHERE user_id=? AND status='active'",
                                    (session.user_id,)).fetchone()
                valid = False
                if row is not None and stored is not None:
                    try:
                        valid = _HASHER.verify(stored[0], password)
                    except (InvalidHashError, VerificationError, VerifyMismatchError):
                        pass
                if not valid:
                    db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                               (now, "reauthentication_failure", 0,
                                json.dumps({"user_id": session.user_id}, sort_keys=True)))
                    return False
                db.execute("UPDATE sessions SET reauthenticated_at_utc=? WHERE token_hash=? AND revoked_at_utc IS NULL",
                           (now, _token_hash(session.token)))
                db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                           (now, "reauthentication_success", 0,
                            json.dumps({"user_id": session.user_id}, sort_keys=True)))
                return True

    def _require_recent_reauthentication(self, db: sqlite3.Connection,
                                         session: IdentitySession) -> None:
        row = db.execute("""SELECT s.reauthenticated_at_utc FROM sessions s JOIN users u ON u.user_id=s.user_id
            WHERE s.token_hash=? AND s.revoked_at_utc IS NULL AND u.status='active'
            AND s.user_session_version=u.session_version""", (_token_hash(session.token),)).fetchone()
        if row is None:
            raise AuthenticationError("Reauthentication is required.")
        try:
            reauth_time = datetime.fromisoformat(row[0])
        except (TypeError, ValueError):
            raise AuthenticationError("Reauthentication is required.")
        if _now() - reauth_time > timedelta(minutes=5):
            raise AuthenticationError("Reauthentication is required.")

    def cleanup_sessions(self) -> int:
        """Revoke expired/inactive sessions; retain rows for audit history."""
        self.initialize()
        now = _now()
        inactivity_cutoff = _stamp(now - self.inactivity_timeout)
        lifetime_cutoff = _stamp(now - self.maximum_lifetime)
        with database_connection(self.database_path) as db:
            with db:
                cursor = db.execute("""UPDATE sessions SET revoked_at_utc=? WHERE revoked_at_utc IS NULL
                    AND (expires_at_utc<=? OR last_activity_at_utc<=? OR created_at_utc<=?)""",
                    (_stamp(now), _stamp(now), inactivity_cutoff, lifetime_cutoff))
                if cursor.rowcount:
                    db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                               (_stamp(now), "session_cleanup", cursor.rowcount, "{}"))
                return cursor.rowcount

    def create_user(self, actor: IdentitySession, username: str, password: str) -> UserView:
        self.require_permission(actor, "users.manage")
        display, normalized = self._validated_username(username)
        self._validate_password(password)
        now = _stamp()
        try:
            with database_connection(self.database_path) as db:
                with db:
                    self._require_current_admin(db, actor)
                    self._require_recent_reauthentication(db, actor)
                    if db.execute("SELECT 1 FROM users WHERE normalized_username=?", (normalized,)).fetchone():
                        raise AccountError("That username already exists.")
                    user_id = self._insert_user(db, display, normalized, _HASHER.hash(password), now)
                    self._grant_role(db, user_id, "standard_user", now, actor.user_id)
                    self._audit(db, now, "user_create", actor.user_id, user_id)
                    return self._user_view(db, user_id)
        except sqlite3.IntegrityError as exc:
            raise AccountError("That username already exists or the account conflicts with current data.") from exc

    def list_users(self, actor: IdentitySession) -> tuple[UserView, ...]:
        self.require_permission(actor, "users.manage")
        with database_connection(self.database_path) as db:
            actor_row = self._session_row(db, actor)
            if actor_row is None:
                raise AuthorizationError("Not authorized for this operation.")
            rows = db.execute("SELECT user_id FROM users ORDER BY normalized_username").fetchall()
            return tuple(self._user_view(db, row[0]) for row in rows)

    def lookup_user(self, actor: IdentitySession, username: str) -> UserView | None:
        self.require_permission(actor, "users.manage")
        normalized = normalize_username(username)
        with database_connection(self.database_path) as db:
            row = db.execute("SELECT user_id FROM users WHERE normalized_username=?", (normalized,)).fetchone()
            return self._user_view(db, row[0]) if row else None

    @staticmethod
    def _user_view(db: sqlite3.Connection, user_id: int) -> UserView:
        row = db.execute("""SELECT user_id,username,status,created_at_utc,updated_at_utc,last_login_at_utc
            FROM users WHERE user_id=?""", (user_id,)).fetchone()
        roles = tuple(r[0] for r in db.execute("""SELECT r.role_key FROM roles r JOIN user_roles ur
            ON ur.role_id=r.role_id WHERE ur.user_id=? ORDER BY r.role_key""", (user_id,)))
        return UserView(*row, roles)

    @staticmethod
    def _validated_username(username: str) -> tuple[str, str]:
        normalized = normalize_username(username)
        return username.strip(), normalized

    @staticmethod
    def _validate_password(password: str) -> None:
        if not isinstance(password, str) or len(password) < 12:
            raise AccountError("Password must contain at least 12 characters.")

    @staticmethod
    def _insert_user(db: sqlite3.Connection, username: str, normalized: str,
                     password_hash: str, now: str) -> int:
        cursor = db.execute("""INSERT INTO users(username,normalized_username,password_hash,status,
            created_at_utc,updated_at_utc,password_changed_at_utc)
            VALUES (?,?,?,'active',?,?,?)""", (username, normalized, password_hash, now, now, now))
        return int(cursor.lastrowid)

    @staticmethod
    def _grant_role(db: sqlite3.Connection, user_id: int, role: str, when: str, grantor: int | None) -> None:
        if role not in _ROLE_KEYS:
            raise AccountError("Unknown role.")
        db.execute("INSERT INTO user_roles(user_id,role_id,granted_at_utc,granted_by) "
                   "SELECT ?,role_id,?,? FROM roles WHERE role_key=?", (user_id, when, grantor, role))

    @staticmethod
    def _audit(db: sqlite3.Connection, when: str, action: str, actor_id: int | None, target_id: int | None) -> None:
        db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                   (when, action, 1, json.dumps({"actor_user_id": actor_id, "target_user_id": target_id}, sort_keys=True)))

    @staticmethod
    def _revoke_sessions(db: sqlite3.Connection, user_id: int, when: str, reason: str) -> int:
        cursor = db.execute("UPDATE sessions SET revoked_at_utc=? WHERE user_id=? AND revoked_at_utc IS NULL",
                            (when, user_id))
        if cursor.rowcount:
            db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                       (when, "session_revocation", cursor.rowcount,
                        json.dumps({"user_id": user_id, "reason": reason}, sort_keys=True)))
        return cursor.rowcount

    def _require_current_admin(self, db: sqlite3.Connection, actor: IdentitySession) -> None:
        row = self._session_row(db, actor)
        allowed = db.execute("""SELECT 1 FROM user_roles ur JOIN roles r ON r.role_id=ur.role_id
            WHERE ur.user_id=? AND r.role_key='administrator'""", (actor.user_id,)).fetchone()
        if row is None or allowed is None:
            raise AuthorizationError("Not authorized for this operation.")

    @staticmethod
    def _admin_count(db: sqlite3.Connection) -> int:
        return int(db.execute("""SELECT count(*) FROM users u JOIN user_roles ur ON ur.user_id=u.user_id
            JOIN roles r ON r.role_id=ur.role_id WHERE r.role_key='administrator' AND u.status='active'""").fetchone()[0])

    def set_account_status(self, actor: IdentitySession, user_id: int, status: str) -> None:
        if status not in {"active", "inactive", "locked"}:
            raise AccountError("Invalid account status.")
        self.require_permission(actor, "users.manage")
        now = _stamp()
        with database_connection(self.database_path) as db:
            with db:
                self._require_current_admin(db, actor)
                self._require_recent_reauthentication(db, actor)
                target = db.execute("SELECT status FROM users WHERE user_id=?", (user_id,)).fetchone()
                if target is None:
                    raise AccountError("Account not found.")
                if user_id == actor.user_id and status != "active":
                    raise AccountError("An administrator cannot deactivate their own account.")
                if status != "active" and target[0] == "active":
                    admin = db.execute("""SELECT 1 FROM user_roles ur JOIN roles r ON r.role_id=ur.role_id
                        WHERE ur.user_id=? AND r.role_key='administrator'""", (user_id,)).fetchone()
                    if admin and self._admin_count(db) <= 1:
                        raise AccountError("The last active administrator cannot be deactivated.")
                db.execute("""UPDATE users SET status=?,updated_at_utc=?,session_version=session_version+1,
                    failed_login_count=CASE WHEN ?='active' THEN 0 ELSE failed_login_count END,
                    locked_until_utc=CASE WHEN ?='active' THEN NULL ELSE locked_until_utc END
                    WHERE user_id=?""", (status, now, status, status, user_id))
                self._revoke_sessions(db, user_id, now, "account_status_change")
                self._audit(db, now, "account_status_change", actor.user_id, user_id)

    def assign_role(self, actor: IdentitySession, user_id: int, role: str) -> None:
        self._change_role(actor, user_id, role, add=True)

    def remove_role(self, actor: IdentitySession, user_id: int, role: str) -> None:
        self._change_role(actor, user_id, role, add=False)

    def _change_role(self, actor: IdentitySession, user_id: int, role: str, *, add: bool) -> None:
        if role not in _ROLE_KEYS:
            raise AccountError("Unknown role.")
        self.require_permission(actor, "roles.manage")
        now = _stamp()
        with database_connection(self.database_path) as db:
            with db:
                self._require_current_admin(db, actor)
                self._require_recent_reauthentication(db, actor)
                if user_id == actor.user_id:
                    raise AuthorizationError("Administrators cannot change their own roles.")
                exists = db.execute("SELECT 1 FROM users WHERE user_id=?", (user_id,)).fetchone()
                if exists is None:
                    raise AccountError("Account not found.")
                has_admin = role == "administrator" and db.execute("""SELECT 1 FROM user_roles ur JOIN roles r
                    ON r.role_id=ur.role_id WHERE ur.user_id=? AND r.role_key='administrator'""", (user_id,)).fetchone()
                if not add and has_admin and self._admin_count(db) <= 1:
                    raise AccountError("The last active administrator role cannot be removed.")
                if add:
                    self._grant_role(db, user_id, role, now, actor.user_id)
                else:
                    db.execute("DELETE FROM user_roles WHERE user_id=? AND role_id=(SELECT role_id FROM roles WHERE role_key=?)",
                               (user_id, role))
                db.execute("UPDATE users SET updated_at_utc=?,session_version=session_version+1 WHERE user_id=?", (now, user_id))
                self._revoke_sessions(db, user_id, now, "role_change")
                self._audit(db, now, "role_grant" if add else "role_remove", actor.user_id, user_id)

    def change_password(self, session: IdentitySession, old_password: str, new_password: str) -> None:
        self._validate_password(new_password)
        now = _stamp()
        with database_connection(self.database_path) as db:
            with db:
                row = self._session_row(db, session, touch=False)
                user = db.execute("SELECT password_hash FROM users WHERE user_id=?", (session.user_id,)).fetchone()
                if row is None or user is None:
                    raise AuthenticationError("Reauthentication is required.")
                try:
                    valid = _HASHER.verify(user[0], old_password)
                except (InvalidHashError, VerificationError, VerifyMismatchError):
                    valid = False
                if not valid:
                    raise AuthenticationError("Reauthentication is required.")
                db.execute("UPDATE users SET password_hash=?,password_changed_at_utc=?,updated_at_utc=?,session_version=session_version+1 WHERE user_id=?",
                           (_HASHER.hash(new_password), now, now, session.user_id))
                self._revoke_sessions(db, session.user_id, now, "password_change")
                self._audit(db, now, "password_change", session.user_id, session.user_id)

    def reset_password(self, actor: IdentitySession, user_id: int, new_password: str,
                       *, actor_password: str) -> None:
        if not self.reauthenticate(actor, actor_password):
            raise AuthenticationError("Reauthentication is required.")
        self.require_permission(actor, "users.manage")
        self._validate_password(new_password)
        now = _stamp()
        with database_connection(self.database_path) as db:
            with db:
                self._require_current_admin(db, actor)
                self._require_recent_reauthentication(db, actor)
                if db.execute("SELECT 1 FROM users WHERE user_id=?", (user_id,)).fetchone() is None:
                    raise AccountError("Account not found.")
                db.execute("UPDATE users SET password_hash=?,password_changed_at_utc=?,updated_at_utc=?,session_version=session_version+1 WHERE user_id=?",
                           (_HASHER.hash(new_password), now, now, user_id))
                self._revoke_sessions(db, user_id, now, "password_reset")
                self._audit(db, now, "password_reset", actor.user_id, user_id)


class AuthorizedDatabaseService:
    """Permission-checking application facade over local database operations."""

    def __init__(self, identity: IdentityService, store) -> None:
        self.identity = identity
        self.manager = DatabaseManager(store)
        if self.manager.database_path != identity.database_path:
            raise AuthorizationError("Mismatched database.")

    def search_events(self, actor: IdentitySession, query: str = "", limit: int = 100, offset: int = 0):
        self.identity.require_permission(actor, "events.view")
        return self.manager.search(query, limit, offset)

    def health(self, actor: IdentitySession) -> dict:
        self.identity.require_permission(actor, "database.health.view")
        return self.manager.health_details()

    def create_backup(self, actor: IdentitySession) -> Path:
        self.identity.require_permission(actor, "database.backup.create")
        return self.manager.backup()

    def preview_retention(self, actor: IdentitySession, **policy):
        self.identity.require_permission(actor, "database.retention.preview")
        return self.manager.retention_preview(**policy)

    def apply_retention(self, actor: IdentitySession, preview, *, confirm: bool = False):
        self.identity.require_permission(actor, "database.retention.apply")
        with database_connection(self.identity.database_path) as db:
            self.identity._require_recent_reauthentication(db, actor)
        return self.manager.apply_retention(preview, confirm=confirm)

    def restore_offline(self, actor: IdentitySession, backup: str | Path, *, maintenance: bool = False):
        self.identity.require_permission(actor, "database.maintenance")
        if not maintenance:
            raise AuthorizationError("Offline maintenance mode is required.")
        from app.database.recovery import exclusive
        with exclusive(self.identity.database_path):
            with database_connection(self.identity.database_path) as db:
                self.identity._require_recent_reauthentication(db, actor)
            return self.manager.restore_backup(backup, maintenance=True)


def migrate_legacy_accounts(database_path: str | Path, *, account_store: LocalAccountStore | None = None,
                            administrator_username: str) -> dict[str, object]:
    """Explicitly import validated Argon2id hashes; never called at startup.

    The credential file is retained. A verified byte-for-byte local recovery
    copy and a protected database backup are made before the import transaction.
    """
    source = account_store or LocalAccountStore(DEFAULT_ACCOUNT_STORE)
    source_bytes_before = source.path.read_bytes()
    accounts = source._load_accounts()  # validated by the existing store parser
    source_bytes = source.path.read_bytes()
    if hashlib.sha256(source_bytes_before).digest() != hashlib.sha256(source_bytes).digest():
        raise AccountError("Legacy credential storage changed while it was being validated.")
    normalized: dict[str, tuple[str, str]] = {}
    for username, password_hash in accounts.items():
        key = username.casefold()
        if key in normalized:
            raise AccountError("Legacy accounts contain usernames that collide after normalization.")
        try:
            params = extract_parameters(password_hash)
        except InvalidHashError as exc:
            raise AccountError("Legacy account data contains an invalid password hash.") from exc
        if params.type.name.lower() != "id":
            raise AccountError("Legacy account data contains a hash that is not Argon2id.")
        normalized[key] = (username, password_hash)
    admin_key = normalize_username(administrator_username)
    if admin_key not in normalized:
        raise AccountError("Select an existing legacy account for the initial administrator role.")
    path = Path(database_path)
    initialize_database(path)
    with closing(sqlite3.connect(path.resolve().as_uri()+"?mode=ro", uri=True)) as db:
        source_state = db.execute("SELECT active_source FROM identity_state WHERE singleton=1").fetchone()[0]
        count = db.execute("SELECT count(*) FROM users").fetchone()[0]
    if source_state == "database":
        raise AccountError("Database credentials are already active; the legacy migration has already completed.")
    if count:
        raise AccountError("Database identities already exist; refusing to merge credential sources.")
    # Back up the legacy hash document without displaying or changing its contents.
    source_digest = hashlib.sha256(source_bytes).hexdigest()
    backup = source.path.with_name(source.path.name + ".pre-d60b2.bak")
    if backup.exists():
        if hashlib.sha256(backup.read_bytes()).hexdigest() != source_digest:
            raise AccountError("An existing credential recovery copy does not match the source file.")
    else:
        fd = os.open(backup, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(source_bytes)
            stream.flush()
            os.fsync(stream.fileno())
    if hashlib.sha256(backup.read_bytes()).hexdigest() != source_digest:
        raise AccountError("Credential recovery copy verification failed.")
    manager = DatabaseManager(type("_Store", (), {"database_path": path, "initialize": lambda self: initialize_database(path)})())
    database_backup = manager.backup(purpose="manual", protected=True)
    now = _stamp()
    try:
        with database_connection(path) as db:
            with db:
                for key, (username, password_hash) in normalized.items():
                    user_id = IdentityService._insert_user(db, username, key, password_hash, now)
                    IdentityService._grant_role(db, user_id,
                        "administrator" if key == admin_key else "standard_user", now, None)
                imported = {row[0]: row[1] for row in db.execute(
                    "SELECT normalized_username,password_hash FROM users")}
                if imported != {key: item[1] for key, item in normalized.items()}:
                    raise AccountError("Imported credential verification failed; the transaction was rolled back.")
                if hashlib.sha256(source.path.read_bytes()).hexdigest() != source_digest:
                    raise AccountError("Legacy credential storage changed before activation; the transaction was rolled back.")
                db.execute("UPDATE identity_state SET active_source='database',activated_at_utc=?,credential_backup_name=? WHERE singleton=1",
                           (now, backup.name))
                db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                           (now, "credential_migration", len(normalized), json.dumps({
                               "legacy_backup": backup.name, "legacy_sha256": source_digest,
                               "database_backup": database_backup.name,
                               "administrator_user_id": db.execute("SELECT user_id FROM users WHERE normalized_username=?", (admin_key,)).fetchone()[0],
                           }, sort_keys=True)))
    except Exception as exc:
        # The import transaction rolls back. Record a minimal outcome separately;
        # never include credential material or exception text.
        try:
            with database_connection(path) as db:
                with db:
                    db.execute("INSERT INTO db_audit(timestamp,action,affected,details) VALUES (?,?,?,?)",
                               (_stamp(), "credential_migration_failure", 0,
                                json.dumps({"error_type": type(exc).__name__}, sort_keys=True)))
        except (DatabaseError, sqlite3.Error, OSError):
            pass
        raise
    return {"imported_accounts": len(normalized), "active_source": "database",
            "credential_backup": backup, "database_backup": database_backup}


def authenticate_compatible(username: str, password: str, *, database_path: str | Path,
                             account_store: LocalAccountStore | None = None,
                             identity_service: IdentityService | None = None) -> LoginResult:
    """Route to exactly one credential source according to explicit migration state."""
    service = identity_service or IdentityService(database_path)
    try:
        source = service.auth_source()
    except (DatabaseError, sqlite3.Error, OSError):
        return LoginResult(False)
    if source == "unavailable":
        return LoginResult(False)
    if source == "database":
        try:
            return service.login(username, password)
        except (DatabaseError, sqlite3.Error, OSError):
            # Once the database source is authoritative, availability failures must
            # fail closed and never fall through to legacy credentials.
            return LoginResult(False)
    legacy = account_store or LocalAccountStore(DEFAULT_ACCOUNT_STORE)
    if legacy.authenticate(username.strip() if isinstance(username, str) else "", password):
        # Legacy mode has no durable user/role identity, so report the authenticated
        # transition state without manufacturing an authorization principal.
        return LoginResult(True, None, "Signed in using the legacy account store.")
    return LoginResult(False)
