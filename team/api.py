import hashlib
import re
import secrets

from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse

from .policy import valid_site
from .store import now, uid

ph = PasswordHasher()
dummy = ph.hash(secrets.token_hex(32))
ADMIN = "administrator"


def digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


class Denied(Exception):
    pass


def require(ok, reason="Invalid request"):
    if not ok:
        raise Denied(reason)


def name(value):
    require(
        re.fullmatch(r"[a-z0-9][a-z0-9_.-]{0,39}", value.lower()),
        "Use letters, numbers, dot, dash or underscore",
    )
    return value.lower()


def password(value):
    require(12 <= len(value) <= 128 and value.strip(), "Use 12 to 128 characters")
    return ph.hash(value)


def bootstrap(store, user, pw, device):
    with store.tx() as t:
        require(not t.one("SELECT name FROM sw_people"), "Already initialized")
        t.run(
            "INSERT INTO sw_people(name,password_hash,role) VALUES(?,?,?)",
            name(user),
            password(pw),
            ADMIN,
        )
        t.run(
            "INSERT INTO sw_devices VALUES(?,?,1,?)",
            digest(device),
            "Server console",
            now(),
        )
        t.audit(name(user), "initialized")


def issue(t, sid, person, dev, expiry):
    a, r = secrets.token_hex(32), secrets.token_hex(32)
    t.run(
        "UPDATE sw_sessions SET access_hash=?,refresh_hash=?,access_end=?,seen=? WHERE id=?",
        digest(a),
        digest(r),
        now() + 600,
        now(),
        sid,
    )
    return dict(access=a, refresh=r, session=sid, expires=expiry)


def alert(t, person, dev, category, severity, detail):
    t.run(
        "INSERT INTO sw_alerts VALUES(?,?,?,?,?,?,?,?,?)",
        uid(),
        now(),
        person,
        dev,
        category,
        severity,
        detail,
        "new",
        "",
    )


def login(t, p, dev):
    user = name(p.get("user", ""))
    row = t.one("SELECT * FROM sw_people WHERE name=?", user)
    valid = row and row["enabled"] and row["locked_until"] <= now()
    try:
        ph.verify(row["password_hash"] if valid else dummy, p.get("password", ""))
    except VerifyMismatchError:
        valid = False
    if not valid:
        if row and row["enabled"] and row["locked_until"] <= now():
            count = row["failures"] + 1
            t.run(
                "UPDATE sw_people SET failures=?,locked_until=? WHERE name=?",
                count % 5,
                now() + 300 if count >= 5 else 0,
                user,
            )
            if count == 5:
                alert(t, user, dev, "Account lockout", "high", "Five failed attempts")
            t.audit(user, "failed sign-in", device=dev)
        return {"error": "Sign-in failed or temporarily locked"}
    t.run("UPDATE sw_people SET failures=0,locked_until=0 WHERE name=?", user)
    device = t.one("SELECT approved FROM sw_devices WHERE id=?", dev)
    if not device:
        label = name(p.get("label", "desktop"))
        t.run("INSERT INTO sw_devices VALUES(?,?,0,?)", dev, label, now())
        t.audit(user, "requested enrollment", label, dev)
    if not device or device["approved"] != 1:
        return {"error": "Device approval required"}
    sid = uid()
    expiry = now() + 28800
    t.run(
        "INSERT INTO sw_sessions VALUES(?,?,?,?,?,?,?,?,?,0)",
        sid,
        user,
        dev,
        uid(),
        uid(),
        now(),
        now(),
        now(),
        expiry,
    )
    t.audit(user, "signed in", device=dev)
    return issue(t, sid, user, dev, expiry)


def policy_links(t):
    # Additive migration for existing Team installations. No account or role changes.
    t.run("""CREATE TABLE IF NOT EXISTS sw_policy_links (
        person TEXT PRIMARY KEY REFERENCES sw_people(name),
        token_hash TEXT UNIQUE NOT NULL, last_seen BIGINT NOT NULL,
        report TEXT NOT NULL)""")
    t.run("""CREATE TABLE IF NOT EXISTS sw_pc_catalog (
        person TEXT NOT NULL REFERENCES sw_people(name), filename TEXT NOT NULL,
        digest TEXT NOT NULL, PRIMARY KEY(person, digest))""")


def dispatch(t, op, p):
    dev = digest(p.get("device", ""))
    require(re.fullmatch("[a-f0-9]{64}", p.get("device", "")))
    if op == "pc_catalog":
        policy_links(t)
        owner = t.one("SELECT person FROM sw_policy_links WHERE token_hash=?", dev)
        require(owner, "Invalid or replaced PC link")
        person = owner["person"]
        entries = {}
        for k, v in p.items():
            if k in ("access", "device"):
                continue
            require(re.fullmatch("[a-f0-9]{64}", k) and
                    re.fullmatch(r"[a-zA-Z0-9_. +()-]{1,85}\.[Ee][Xx][Ee]", v))
            entries[k] = v
        require(len(entries) <= 36)
        t.run("DELETE FROM sw_pc_catalog WHERE person=?", person)
        for digest_key, filename in entries.items():
            t.run("INSERT INTO sw_pc_catalog VALUES(?,?,?)", person, filename, digest_key)
        t.audit(person, "PC inventory submitted", str(len(entries)))
        return {}
    if op == "pc_rules":
        # A PC link is a read-only capability for one person's current role.
        # It cannot act as a login or choose the subject of the policy.
        policy_links(t)
        row = t.one("""SELECT p.name,p.enabled,p.role FROM sw_policy_links l
                       JOIN sw_people p ON p.name=l.person WHERE token_hash=?""", dev)
        require(row, "Invalid or replaced PC link")
        report = p.get("report", "checking")
        require(report in ("checking", "audit", "enforced", "error", "pending"))
        t.run("UPDATE sw_policy_links SET last_seen=?,report=? WHERE token_hash=?", now(), report, dev)
        enabled = bool(row["enabled"] and row["role"] != ADMIN)
        rules = t.all("SELECT kind,target FROM sw_grants WHERE role=? ORDER BY kind,target",
                      row["role"]) if enabled else []
        return {"person": row["name"], "role": row["role"], "enabled": enabled, "grants": rules}
    if op == "login":
        return login(t, p, dev)
    if op == "refresh":
        old = t.one(
            """SELECT s.id,s.person,s.expires FROM sw_sessions s JOIN sw_people p ON s.person=p.name
            JOIN sw_devices d ON d.id=s.device WHERE s.device=? AND s.refresh_hash=? AND s.revoked=0
            AND s.expires>? AND p.enabled=1 AND d.approved=1""",
            dev,
            digest(p.get("refresh", "")),
            now(),
        )
        require(old, "Session ended")
        return issue(t, old["id"], old["person"], dev, old["expires"])
    token = digest(p.get("access", ""))
    s = t.one(
        """SELECT s.id,s.person,p.role,s.expires FROM sw_sessions s
             JOIN sw_people p ON p.name=s.person JOIN sw_devices d ON d.id=s.device
             WHERE s.access_hash=? AND s.access_end>? AND s.device=? AND s.revoked=0
             AND s.expires>? AND p.enabled=1 AND d.approved=1""",
        token,
        now(),
        dev,
        now(),
    )
    require(s, "Session ended")
    user, role = s["person"], s["role"]
    t.run("UPDATE sw_sessions SET seen=? WHERE id=?", now(), s["id"])

    def audit(action, detail=""):
        t.audit(user, action, detail, dev)

    if op == "password":
        current = t.one("SELECT password_hash FROM sw_people WHERE name=?", user)
        try:
            ph.verify(current["password_hash"], p.get("current", ""))
        except VerifyMismatchError:
            t.run("UPDATE sw_sessions SET revoked=1 WHERE id=?", s["id"])
            audit("password change rejected")
            return {"error": "Session ended"}
        t.run(
            "UPDATE sw_people SET password_hash=? WHERE name=?",
            password(p.get("password", "")),
            user,
        )
        t.run(
            "UPDATE sw_sessions SET revoked=1 WHERE person=? AND id<>?", user, s["id"]
        )
        audit("password changed")
        return {}
    if op == "logout":
        t.run("UPDATE sw_sessions SET revoked=1 WHERE id=?", s["id"])
        audit("signed out")
        return {}
    if op in ("authorize", "opened"):
        item = t.one(
            "SELECT * FROM sw_grants WHERE id=? AND role=?", p.get("id", ""), role
        )
        if not item or (op == "authorize" and p.get("target") != item["target"]):
            alert(
                t,
                user,
                dev,
                "Launch denied",
                "medium",
                "Permission or file check failed",
            )
            audit("denied launch", "Missing permission or version mismatch")
            return {"error": "Permission denied or app version changed"}
        audit(
            "authorized" if op == "authorize" else "client reported open", item["label"]
        )
        return {"grant": item}
    if op == "summary":
        numbers = []
        for k in ("packets", "flows", "drops", "low", "medium", "high", "critical"):
            value = p.get(k, "")
            require(re.fullmatch("[0-9]{1,16}", value))
            numbers.append(int(value))
        t.run(
            """INSERT INTO sw_metrics VALUES(?,?,?,?,?) ON CONFLICT(session_id) DO UPDATE SET
              packets=excluded.packets,flows=excluded.flows,drops=excluded.drops,updated=excluded.updated""",
            s["id"],
            *numbers[:3],
            now(),
        )
        detail = " ".join(f"{k}={p[k]}" for k in ("low", "medium", "high", "critical"))
        if sum(numbers[3:]):
            severity = next(
                k for k in ("critical", "high", "medium", "low") if int(p[k])
            )
            alert(t, user, dev, "Client IDS snapshot", severity, detail)
        audit("shared IDS summary", detail)
        return {}
    if op == "state":
        result = dict(
            workspace=t.all(
                "SELECT * FROM sw_grants WHERE role=? ORDER BY label", role
            ),
            user=user,
            role=role,
            session=s["id"],
        )
        if role == ADMIN:
            policy_links(t)
            result.update(
                catalog=t.all("""SELECT c.person, p.role, c.filename, c.digest FROM sw_pc_catalog c
                                JOIN sw_people p ON c.person=p.name ORDER BY c.person,c.filename"""),
                alerts=t.all(
                    "SELECT stamp,severity,category,detail,person,status,owner,device,id FROM sw_alerts ORDER BY stamp DESC LIMIT 200"
                ),
                metrics=t.all("""SELECT person,packets,flows,drops,updated,device FROM sw_metrics
                                      JOIN sw_sessions ON session_id=id ORDER BY updated DESC LIMIT 100"""),
                history=t.all(
                    "SELECT stamp,actor,action,detail,device FROM sw_history ORDER BY stamp DESC LIMIT 200"
                ),
                sessions=t.all(
                    """SELECT s.person,d.label,s.started,s.seen,s.expires,s.id,s.device
                            FROM sw_sessions s JOIN sw_devices d ON s.device=d.id
                            WHERE s.revoked=0 AND s.expires>? ORDER BY s.seen DESC""",
                    now(),
                ),
                clock=now(),
                grants=t.all("SELECT * FROM sw_grants ORDER BY role,label"),
                devices=t.all("SELECT * FROM sw_devices ORDER BY created DESC"),
                roles=t.all("SELECT name FROM sw_roles ORDER BY name"),
                people=t.all("""SELECT p.name,p.role,p.enabled,
                                 coalesce(l.report,'unlinked') AS pc_status,l.last_seen AS pc_seen
                                 FROM sw_people p LEFT JOIN sw_policy_links l ON l.person=p.name
                                 ORDER BY p.name"""),
            )
        return result
    require(role == ADMIN, "Administrator required")
    target = p.get("id", "")
    if op in ("pc_link", "pc_unlink"):
        policy_links(t)
        target = name(target)
        t.run("DELETE FROM sw_pc_catalog WHERE person=?", target)
        if op == "pc_unlink":
            require(t.run("DELETE FROM sw_policy_links WHERE person=?", target).rowcount, "No PC link")
        else:
            require(t.one("SELECT name FROM sw_people WHERE name=? AND enabled=1 AND role<>?",
                          target, ADMIN), "Choose an enabled staff account")
            link = p.get("link", "")
            require(re.fullmatch("[a-f0-9]{64}", link))
            t.run("""INSERT INTO sw_policy_links VALUES(?,?,0,'pending')
                  ON CONFLICT(person) DO UPDATE SET token_hash=excluded.token_hash,
                  last_seen=0,report='pending'""", target, digest(link))
    elif op == "revoke":
        require(target != s["id"], "Use Sign out for this session")
        require(
            t.run(
                "UPDATE sw_sessions SET revoked=1 WHERE id=? AND revoked=0", target
            ).rowcount
        )
    elif op in ("acknowledge", "resolve"):
        require(
            t.run(
                "UPDATE sw_alerts SET status=?,owner=? WHERE id=? AND status!='resolved'",
                "resolved" if op == "resolve" else "acknowledged",
                user,
                target,
            ).rowcount,
            "Unavailable alert",
        )
    elif op == "grant":
        kind, item, label, new = (
            p.get("kind"),
            p.get("target", ""),
            p.get("label", "").strip(),
            name(p.get("role", "")),
        )
        require(t.one("SELECT name FROM sw_roles WHERE name=?", new))
        require(
            re.fullmatch("[a-zA-Z0-9 ._+-]{1,60}", label),
            "Use a short app or site name",
        )
        require(
            (kind == "site" and valid_site(item))
            or (kind == "app" and re.fullmatch("[a-f0-9]{64}", item)),
            "Use a reviewed app or simple HTTPS URL",
        )
        require(
            not t.one(
                "SELECT id FROM sw_grants WHERE role=? AND kind=? AND target=?",
                new,
                kind,
                item,
            ),
            "Already allowed",
        )
        t.run("INSERT INTO sw_grants VALUES(?,?,?,?,?)", uid(), new, label, kind, item)
        target = new + " / " + label
    elif op == "remove":
        require(t.run("DELETE FROM sw_grants WHERE id=?", target).rowcount)
    elif op in ("approve", "block"):
        require(target != dev, "Cannot block this console")
        require(
            t.run(
                "UPDATE sw_devices SET approved=? WHERE id=?",
                1 if op == "approve" else -1,
                target,
            ).rowcount,
            "Unknown device",
        )
        t.run("UPDATE sw_sessions SET revoked=1 WHERE device=?", target)
    elif op == "role":
        target = name(target)
        require(
            not t.one("SELECT name FROM sw_roles WHERE name=?", target),
            "Role already exists",
        )
        t.run("INSERT INTO sw_roles VALUES(?)", target)
    elif op in ("create", "assign", "disable", "enable", "reset"):
        target = name(target)
        require(target != user, "Cannot change yourself here")
        exists = t.one("SELECT name FROM sw_people WHERE name=?", target)
        require(bool(exists) == (op != "create"), "Check the account name")
        if op in ("create", "assign"):
            new = name(p.get("role", ""))
            require(
                t.one("SELECT name FROM sw_roles WHERE name=?", new), "Unknown role"
            )
            if op == "create":
                t.run(
                    "INSERT INTO sw_people(name,password_hash,role) VALUES(?,?,?)",
                    target,
                    password(p.get("password", "")),
                    new,
                )
            else:
                t.run("UPDATE sw_people SET role=? WHERE name=?", new, target)
        elif op == "reset":
            t.run(
                "UPDATE sw_people SET password_hash=?,locked_until=0,failures=0 WHERE name=?",
                password(p.get("password", "")),
                target,
            )
        else:
            t.run(
                "UPDATE sw_people SET enabled=? WHERE name=?",
                int(op == "enable"),
                target,
            )
        t.run("UPDATE sw_sessions SET revoked=1 WHERE person=?", target)
        if op in ("create", "assign"):
            target += " / " + new
    else:
        raise Denied("Unknown operation")
    audit(op, target)
    return {}


def create_app(store):
    app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None)
    from fastapi.exceptions import RequestValidationError

    @app.exception_handler(RequestValidationError)
    async def invalid(request, exc):
        return JSONResponse({"error": "Invalid request"}, status_code=400)

    @app.middleware("http")
    async def limit(request, call_next):
        length = request.headers.get("content-length", "")
        if request.method == "POST" and (
            not re.fullmatch("[0-9]{1,5}", length)
            or int(length) > 8192
            or request.headers.get("transfer-encoding")
            or request.headers.get("content-type", "").split(";")[0]
            != "application/json"
        ):
            return JSONResponse({"error": "Invalid body"}, status_code=400)
        return await call_next(request)

    @app.get("/health")
    def health():
        with store.tx() as t:
            return {
                "ready": t.one("SELECT version FROM sw_team_version") == {"version": 1}
            }

    @app.post("/v2/{op}")
    def rpc(op: str, request: Request, p: dict):
        try:
            require(
                all(
                    isinstance(v, str) and len(v) <= 512 and v.isprintable()
                    for v in p.values()
                )
            )
            with store.tx() as t:
                data = dispatch(t, op, p)
        except Denied as exc:
            data = {"error": str(exc)}
        return JSONResponse(
            data,
            status_code=403 if "error" in data else 200,
            headers={"Cache-Control": "no-store"},
        )

    return app
