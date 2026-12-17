"""Company-approved application launcher for the secure workspace window.

Only entries listed in config/workspace_apps.json can be launched. The window never
accepts a free-form command. This is an application-level convenience control: it does
not stop a user from starting other programs outside SecureWork AI.
"""
from __future__ import annotations

import json
import os
import hashlib
import uuid
import tempfile
from datetime import datetime, timezone
import subprocess
from dataclasses import dataclass
from pathlib import Path
from app.security.test_isolation import assert_safe_in_tests

DEFAULT_CONFIG = Path(os.environ.get("SECUREWORK_TEST_CONFIG_DIR", "config")) / "workspace_apps.json"


@dataclass(frozen=True)
class WorkspaceApp:
    name: str
    command: str  # executable path or a name resolvable on PATH


def load_workspace_apps(path: Path | str = DEFAULT_CONFIG) -> list[WorkspaceApp]:
    """Return approved apps; a missing/malformed config yields an empty list (fail closed)."""
    path = assert_safe_in_tests(path, purpose="workspace configuration")
    try:
        data = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        apps = []
        for item in data.get("approved_apps", []):
            name, command = str(item.get("name", "")).strip(), str(item.get("command", "")).strip()
            if name and command:
                apps.append(WorkspaceApp(name, command))
        return apps
    except (OSError, ValueError, AttributeError):
        return []


def resolve(app: WorkspaceApp) -> str | None:
    """Accept only an explicit local executable without arguments or link traversal."""
    from app.database.manager import _reject_reparse_components, DatabaseError
    path = Path(app.command)
    if (not path.is_absolute() or path.drive.startswith("\\\\") or ".." in path.parts
            or ":" in str(path)[2:] or path.suffix.casefold() != ".exe"
            or any(c in app.command for c in ('"', '\0', '\n', '\r'))):
        return None
    try:
        _reject_reparse_components(path)
        if not path.is_file() or path.resolve(strict=True) != path:
            return None
        with path.open('rb') as f:
            if f.read(2) != b'MZ':
                return None
    except (OSError, DatabaseError):
        return None
    return str(path)


def launch(app: WorkspaceApp, approved: list[WorkspaceApp]) -> subprocess.Popen:
    if app not in approved:
        raise PermissionError("Application is not approved")
    exe = resolve(app)
    if not exe:
        raise FileNotFoundError("Approved local executable is missing or unsafe")
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("SECUREWORK_")}
    return subprocess.Popen([exe], shell=False, env=env, cwd=str(Path(exe).parent))


def save_workspace_apps(apps: list[WorkspaceApp], path: Path | str = DEFAULT_CONFIG) -> None:
    """Atomically write the approved list (temp file + replace)."""
    path = assert_safe_in_tests(path, purpose="workspace configuration")
    path.parent.mkdir(parents=True, exist_ok=True)
    from app.database.manager import _reject_reparse_components
    _reject_reparse_components(path)
    with tempfile.NamedTemporaryFile(mode="w",encoding="utf-8",dir=path.parent,delete=False) as f:
        tmp = Path(f.name)
        json.dump({"approved_apps":[vars(a) for a in apps]},f)
    try:
        os.replace(tmp,path)
    finally:
        tmp.unlink(missing_ok=True)


class WorkspaceSession:
    """One authenticated desktop launcher. The JSON list alone never grants launch."""
    def __init__(self, identity, actor, config):
        self.identity, self.actor, self.config = identity,actor,config
        self.session = uuid.uuid4().hex
        self.processes = {}
        self.closed = False

    def _log(self, db, action, key, outcome="success", **details):
        db.execute("""INSERT INTO audit_records(occurred_at_utc,actor_user_id,action,object_type,
                    object_id,outcome,details_json) VALUES(?,?,?,'workspace',?,?,?)""",
                   (datetime.now(timezone.utc).isoformat(),self.actor.user_id,"workspace."+action,key,
                    outcome,json.dumps(dict(workspace=self.session,**details))))

    def _change(self, app, allowed):
        from app.database.manager import database_connection
        from app.database.administration import _require
        permission = "workspace.manage" if allowed is None else "users.manage"
        self.identity.require_permission(self.actor, permission)
        if self.closed:
            raise PermissionError("Workspace has closed")
        key = hashlib.sha256(app.command.casefold().encode()).hexdigest()
        digest = None
        if allowed is not False:
            path = resolve(app)
            if not path:
                raise PermissionError("Choose an absolute local executable")
            with open(path,"rb") as stream:
                digest = hashlib.file_digest(stream,"sha256").hexdigest()
        with database_connection(self.identity.database_path) as db, db:
            db.execute("BEGIN IMMEDIATE")
            _require(self.identity,db,self.actor,"workspace.manage")
            apps = load_workspace_apps(self.config)
            if allowed is not None:
                _require(self.identity,db,self.actor,"users.manage")
                apps = [a for a in apps if a.command.casefold()!=app.command.casefold()]
                if allowed:
                    apps.append(app)
                self._log(db,"approve" if allowed else "remove",key,digest=digest)
                save_workspace_apps(apps,self.config)
                return apps
            record = db.execute("""SELECT action,json_extract(details_json,'$.digest')
                FROM audit_records WHERE object_type='workspace' AND object_id=?
                AND action IN ('workspace.approve','workspace.remove') ORDER BY rowid DESC LIMIT 1""",
                (key,)).fetchone()
            if app not in apps or record != ("workspace.approve",digest):
                raise PermissionError("Administrator approval required for this executable version")
            self._collect(db)
            if len(self.processes) >= 32:
                raise PermissionError("Workspace process limit reached")
            self._log(db,"requested",key)
            proc = launch(app, apps)
            self.processes[proc.pid] = (proc,key)
            self._log(db,"launched",key,pid=proc.pid)
            return proc

    def change(self, app, allowed=None):
        from app.database.manager import database_connection
        from app.security.identity import AuthorizationError
        if allowed is not None and type(allowed) is not bool:
            raise ValueError("Invalid approval")
        try:
            return self._change(app,allowed)
        except (OSError,AuthorizationError) as exc:
            if self.actor is not None and not self.closed and self.identity.session_is_valid(self.actor):
                with database_connection(self.identity.database_path) as db, db:
                    self._log(db,"rejected","request","denied",reason=type(exc).__name__)
            raise PermissionError("Workspace action rejected. Check access, file and approval.") from exc

    def _collect(self, db):
        for pid,(proc,key) in list(self.processes.items()):
            if proc.poll() is not None:
                self._log(db,"exit",key,pid=pid)
                del self.processes[pid]

    def close(self):
        from app.database.manager import database_connection
        self.closed = True
        if self.processes:
            with database_connection(self.identity.database_path) as db, db:
                self._collect(db)
                self._log(db,"closed",self.session,detached=len(self.processes))
            self.processes.clear()
