"""Build an allowlisted Windows source release from this checkout."""
from datetime import datetime, timezone
from pathlib import Path
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZipFile, ZIP_DEFLATED

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "release"
ZIP = OUT / "SecureWork_AI_Final_DBMS.zip"
GUIDES = """README INSTALLATION_GUIDE USER_MANUAL ADMINISTRATOR_MANUAL DATABASE_DOCUMENTATION
SECURITY_DOCUMENTATION TESTING_GUIDE CHANGELOG RELEASE_NOTES KNOWN_LIMITATIONS""".split()
DOCS = """FINAL_PROJECT_REPORT D60_H_RELEASE_REPORT FINAL_DELIVERY_REPORT
D60_E_IMPLEMENTATION_REPORT D60_F_IMPLEMENTATION_REPORT D60_G_SECURITY_VERIFICATION_REPORT
DATABASE_ADMINISTRATION AUTOMATIC_BACKUP DATA_RETENTION DATABASE_BACKUP_RECOVERY
DBMS_GUI_USER_GUIDE DBMS_ADMINISTRATOR_GUIDE DATABASE_AUTHENTICATION_RBAC
FINAL_REGRESSION_REPORT END_TO_END_TEST_REPORT PERFORMANCE_TEST_REPORT
SECURITY_LIMITATIONS PRODUCTION_MIGRATION_GUIDE DATABASE_SCHEMA""".split()
EXAMPLES = {
    "device_policy": {"approved_usb_wifi_adapters":[]},
    "workspace_apps": {"approved_apps":[]},
    "allowed_websites": {"allowed_sites":[]},
    "alert_email": {"recipient":"","smtp_host":"","smtp_port":587,"username":"",
                    "use_ssl":False,"minimum_severity":"high"},
}
SENSITIVE = re.compile(
    r"-----BEGIN (?:[A-Z ]+ )?PRIVATE KEY-----|\$argon2id\$v=\d+\$m=|"
    r"AKIA[A-Z0-9]{16}|gh[pousr]_[A-Za-z0-9]{30,}|sk-[A-Za-z0-9_-]{32,}|"
    r"(?i:[A-Z]:[\\/]Users[\\/]sriha|(?:smtp_password|api_key|session_token|access_token)"
    r"['\"]?\s*[:=]\s*['\"][^'\"]{8,}['\"]|authorization:\s*bearer\s+\S{12,})"
)


def sha(data):
    return hashlib.sha256(data).hexdigest()


def check(name, data):
    if (not data or b"\0" in data or SENSITIVE.search(data.decode("utf-8-sig"))
            or any(p in name.lower().split("/") for p in
                   (".git",".venv","data","logs","models","dataset","__pycache__",".pytest_cache"))
            or name.startswith("config/") and not name.endswith(".example.json")):
        raise ValueError(f"Review excluded or sensitive content in {name}")


def gather():
    paths = [ROOT / d / (f + ".md") for d, group in [("",GUIDES),("docs",DOCS)] for f in group]
    paths.extend(ROOT / name for name in ("requirements.txt","requirements-win-cp314-x64.lock",
                                          ".gitignore","scripts/release_smoke.py"))
    for folder in ("app","tests"):
        paths.extend((ROOT/folder).rglob("*.py"))
    files = {}
    for path in paths:
        if path.resolve() != path or path.is_symlink():
            raise ValueError("Linked source")
        name = path.relative_to(ROOT).as_posix()
        data = path.read_bytes()
        if name == "README.md":
            data = data.split(b"<details>",1)[0].rstrip()+b"\n"
        if not data and path.name == "__init__.py":
            data = b"\n"
        files[name] = data
    for name, obj in EXAMPLES.items():
        files["config/"+name+".example.json"] = (json.dumps(obj,indent=2)+"\n").encode()
    required = {"app/main.py","app/database/setup.py","app/database/manager.py",
                "app/ui/database_panel.py","tests/test_setup.py","tests/test_final_workflow.py"}
    if required - files.keys():
        raise RuntimeError("Incomplete distribution")
    for name,data in files.items():
        check(name,data)
    return files


def smoke(root):
    env = {k:v for k,v in os.environ.items() if not k.upper().startswith("SECUREWORK_")}
    for args in (["-m","pip","check"],["scripts/release_smoke.py"]):
        subprocess.run([sys.executable,"-I",*args],cwd=root,env=env,check=True,timeout=120)


def build():
    if not __debug__:
        raise RuntimeError("Run without optimization")
    if OUT.is_symlink() or OUT.resolve() != OUT:
        raise ValueError("Unsafe release directory")
    OUT.mkdir(exist_ok=True)
    if ZIP.exists() or Path(str(ZIP)+".sha256").exists():
        raise FileExistsError("Archive already exists")
    files = gather()
    stage = Path(tempfile.mkdtemp(prefix="stage-",dir=OUT))
    for name,data in files.items():
        target = stage/name
        target.parent.mkdir(exist_ok=True,parents=True)
        target.write_bytes(data)
    with tempfile.TemporaryDirectory(prefix="sw-smoke-") as tmp:
        shutil.copytree(stage,tmp,dirs_exist_ok=True)
        smoke(tmp)
    manifest = {
        "release":"SecureWork AI D60-H desktop source", "schema":5,
        "built_utc":datetime.now(timezone.utc).isoformat(),
        "dependencies":files["requirements.txt"].decode().splitlines(),
        "lock":"requirements-win-cp314-x64.lock",
        "verification":"Isolated installed-version, pip check and Qt smoke passed. See docs/FINAL_REGRESSION_REPORT.md for run totals.",
        "limitations":files["KNOWN_LIMITATIONS.md"].decode(),
        "scope":"Manifest excludes itself. Archive checksum is supplied separately.",
        "files":[dict(path=name,bytes=len(data),sha256=sha(data)) for name,data in sorted(files.items())]
    }
    files["RELEASE_MANIFEST.json"] = (json.dumps(manifest,indent=2)+"\n").encode()
    check("RELEASE_MANIFEST.json",files["RELEASE_MANIFEST.json"])
    (stage/"RELEASE_MANIFEST.json").write_bytes(files["RELEASE_MANIFEST.json"])
    if {p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file()} != set(files):
        raise RuntimeError("Unexpected staged files")
    with tempfile.TemporaryDirectory(dir=OUT) as scratch:
        candidate = Path(scratch)/ZIP.name
        with ZipFile(candidate,"x",ZIP_DEFLATED,compresslevel=9) as archive:
            for name in sorted(files):
                archive.write(stage/name,name)
        with ZipFile(candidate) as archive:
            if archive.testzip() or sorted(archive.namelist()) != sorted(files):
                raise RuntimeError("Archive integrity or inventory mismatch")
            for name,data in files.items():
                if archive.read(name) != data:
                    raise RuntimeError(name)
            with tempfile.TemporaryDirectory(prefix="sw-smoke-") as tmp:
                archive.extractall(tmp)
                smoke(tmp)
        digest = sha(candidate.read_bytes())
        candidate.rename(ZIP)
        if sha(ZIP.read_bytes()) != digest:
            raise RuntimeError("Publication mismatch")
    with Path(str(ZIP)+".sha256").open("x",encoding="ascii") as handle:
        handle.write(f"{digest}  {ZIP.name}\n")
    print("Verified",stage.name,len(files),ZIP.stat().st_size,digest)


if __name__ == "__main__":
    build()
