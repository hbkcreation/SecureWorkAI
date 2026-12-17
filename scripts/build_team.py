"""Build native Team packages using a verified, isolated CPython and Qt runtime."""

import hashlib
import json
import shutil
import subprocess
import sys
import zipfile
from pathlib import Path

from build_windows import ROOT, compile_cs, copy

release = ROOT / "release"
dest = release / "team-policy"
dest.mkdir(exist_ok=True)
stage = dest / "stage"
desktop = release / "windows-stage"
deps = release / "central-env/Lib/site-packages"
portable = dest / "SecureWork_Team_Managed_Windows.zip"
installer = stage / "Install Team.cmd"
app = stage / "SecureWork_Team.exe"
files = [
    "app/__init__.py",
    "app/database/__init__.py",
    "app/security/__init__.py",
    "app/database/manager.py",
    "app/security/identity.py",
    "app/security/auth.py",
    "app/security/test_isolation.py",
    "docs/TEAM_DEPLOYMENT.md",
    "docs/STAFF_PC_SETUP.md",
    "requirements-team.txt",
]
modules = list((ROOT / "team").glob("*.py"))


def digest(p):
    with p.open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()


def build():
    if stage.exists():
        if stage.resolve() != stage or not (stage / "team_entry.py").is_file():
            raise ValueError("Unexpected build directory")
        shutil.rmtree(stage)
    stage.mkdir()
    copy(ROOT / "scripts/team_entry.py", stage / "team_entry.py")
    for path in modules + [ROOT / key for key in files]:
        copy(path, stage / path.relative_to(ROOT))
    for key, info in json.loads((desktop / "RELEASE_MANIFEST.json").read_bytes())[
        "inventory"
    ].items():
        if not key.startswith("runtime/"):
            continue
        if key.startswith("runtime/Lib/site-packages/") and not key.split("/")[
            3
        ].lower().startswith(("pyside6", "shiboken6")):
            continue
        if digest(desktop / key) != info["sha256"]:
            raise ValueError("Original desktop mismatch")
        copy(desktop / key, stage / key)
    for path in deps.rglob("*"):
        rel = path.relative_to(deps)
        if (
            not path.is_file()
            or set(rel.parts) & {"test", "tests", "__pycache__", "benchmarks"}
            or rel.parts[0]
            .lower()
            .startswith(
                (
                    "pip",
                    "pytest",
                    "_pytest",
                    "httpx",
                    "httpcore",
                    "pygments",
                    "iniconfig",
                    "pluggy",
                    "py.py",
                    "ruff",
                )
            )
            or path.suffix in (".pyc", ".pyo", ".pyi", ".h", ".lib")
            or path.name in ("RECORD", "direct_url.json")
        ):
            continue
        copy(path, stage / "runtime/Lib/site-packages" / rel)
    for flag, name in [
        ("--init", "Initialize Team server"),
        ("--server", "Start Team server"),
    ]:
        (stage / (name + ".cmd")).write_bytes(
            (
                '@echo off\r\n"%~dp0SecureWork_Team.exe" ' + flag + "\r\npause\r\n"
            ).encode()
        )
    copy(ROOT / "scripts/install_team.py", stage / "install_team.py")
    for filename in ("staff_pc.py", "staff_windows.ps1", "change_team_ipv4.py"):
        copy(ROOT / "scripts" / filename, stage / filename)
    for title, entry in [("Staff PC setup", "staff_pc.py"), ("Change Team IPv4", "change_team_ipv4.py")]:
        (stage / (title + ".cmd")).write_bytes(
            ('@echo off\r\n"%~dp0runtime\\python.exe" -I -B "%~dp0' + entry +
             '"\r\npause\r\n').encode("ascii")
        )
    installer.write_bytes(
        b'@echo off\r\n"%~dp0runtime\\python.exe" -I -B "%~dp0install_team.py"\r\npause\r\n'
    )
    for template in ("Launcher",):
        code = (ROOT / "scripts" / (template + ".cs")).read_text()
        code = (
            code.replace("SecureWork_AI", "SecureWork_Team")
            .replace("SecureWork AI", "SecureWork Team")
            .replace("1.0.66", "1.0.77")
        )
        code = code.replace("desktop.py", "team_entry.py").replace(
            '"--setup","--verify","--recover","--upgrade"',
            '"--init","--server","--verify"',
        )
        (dest / (template + ".cs")).write_text(code)
    compile_cs(dest / "Launcher.cs", app)
    (stage / "inventory.json").write_text(
        json.dumps(
            {
                p.relative_to(stage).as_posix(): digest(p)
                for p in stage.rglob("*")
                if p.is_file()
            },
            indent=1,
        )
    )
    subprocess.run([app, "--verify"], check=True)
    with zipfile.ZipFile(portable, "w", zipfile.ZIP_DEFLATED, compresslevel=5) as z:
        for path in stage.rglob("*"):
            if path.is_file():
                z.write(path, path.relative_to(stage))
    with zipfile.ZipFile(portable) as z:
        assert z.testzip() is None
    import tempfile

    with tempfile.TemporaryDirectory() as scratch:
        root = Path(scratch)
        with zipfile.ZipFile(portable) as z:
            z.extractall(root)
        subprocess.run(
            [
                root / "runtime/python.exe",
                "-I",
                "-B",
                root / "install_team.py",
                "--verify",
            ],
            check=True,
        )
    print("Verified extracted ZIP and setup")


def finalize():
    sources = dest / "SecureWork_Team_Managed_Source.zip"
    with zipfile.ZipFile(sources, "w", zipfile.ZIP_DEFLATED) as z:
        for path in (
            modules
            + list((ROOT / "team_tests").glob("*.py"))
            + [
                ROOT / key
                for key in files
                + [
                    "docs/TEAM_EXECUTION_TRACKER.md",
                    "scripts/test_team_pg.py",
                    "scripts/staff_pc.py",
                    "scripts/staff_windows.ps1",
                    "scripts/change_team_ipv4.py",
                    "scripts/build_team.py",
                    "scripts/install_team.py",
                    "scripts/Launcher.cs",
                    "scripts/team_entry.py",
                    "scripts/build_windows.py",
                ]
            ]
        ):
            z.write(path, path.relative_to(ROOT))
    with zipfile.ZipFile(sources) as z:
        assert z.testzip() is None
    (dest / "SHA256SUMS.txt").write_text(
        "".join(digest(p) + "  " + p.name + "\n" for p in (portable, sources))
    )
    print((dest / "SHA256SUMS.txt").read_text())


if __name__ == "__main__":
    if "--finalize" not in sys.argv:
        build()
    finalize()
