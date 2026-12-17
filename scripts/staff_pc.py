"""Interactive IT operator console for one dedicated Windows lab account."""
import ctypes
import json
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT))
from team.staff import PolicyClient, plan, require, revision  # noqa: E402


def windows(mode, user, catalog=(), candidate=None):
    # No credentials or network-provided command lines cross this boundary.
    powershell = Path(os.environ["SystemRoot"]) / "System32/WindowsPowerShell/v1.0/powershell.exe"
    with tempfile.TemporaryDirectory(prefix="team-policy-") as tmp:
        request = Path(tmp) / "input.json"
        request.write_text(json.dumps(dict(user=user, catalog=catalog, plan=candidate)), encoding="utf8")
        subprocess.run([str(powershell), "-NoProfile", "-NonInteractive", "-File",
                        str(ROOT / "staff_windows.ps1"), "-Mode", mode, "-InputFile", str(request)],
                       cwd=ROOT, check=True, timeout=120)
        if mode == "Inspect":
            return json.loads(Path(str(request) + ".out").read_text(encoding="utf-8-sig"))


def synchronize(link, user, catalog, mode, previous=None):
    data = link.fetch("checking" if previous is None else previous[1])
    digest = revision(data)
    if previous and digest == previous[0]:
        return previous
    local = windows("Inspect", user, catalog)
    candidate = plan(data, local, "Enabled" if mode == "Enforce" else "AuditOnly")
    print("\nWindows account", user, local["sid"], "\nTeam user", data["person"], "role", data["role"])
    print("Matching local apps", *candidate["paths"], sep="\n  ")
    print("Edge URL rules", *candidate["sites"], sep="\n  ")
    if candidate["missing"]:
        print("Unmatched app versions remain blocked:", candidate["missing"])
    if previous is None:
        print("Audit logs AppLocker decisions only. Enforcement also restricts Edge URLs.")
        require(input("Confirm the Windows account by typing its full name again ").strip() == user,
                "Cancelled")
        require(input("Type " + mode.upper() + " to apply ").strip() == mode.upper(), "Cancelled")
    windows(mode, user, candidate=candidate)
    report = "audit" if mode == "Audit" else ("pending" if candidate["missing"] else "enforced")
    print("Applied", mode, "at", time.strftime("%H:%M:%S"))
    link.fetch(report)
    return digest, report


def main():
    print("SecureWork Team | Staff PC only | Windows administrator setup")
    require(os.name == "nt" and ctypes.windll.shell32.IsUserAnAdmin(),
            "Open this tool as IT administrator on the dedicated staff PC.")
    mode = input("Mode [Audit / Enforce / Restore] ").strip().title()
    require(mode in ("Audit", "Enforce", "Restore"), "Unknown mode")
    user = input("Local standard Windows account (not the Team login) ").strip()
    if mode == "Restore":
        require(input("Type RESTORE to remove managed restrictions ") == "RESTORE", "Cancelled")
        windows(mode, user)
        print("Previous local policy restored. Restart Edge and sign out of the staff account.")
        return
    from PySide6.QtWidgets import QApplication, QFileDialog
    app = QApplication([])
    path = QFileDialog.getOpenFileName(None, "Private PC link exported by the Team administrator", "",
                                       "PC link (*.json)")[0]
    require(path, "No PC link selected")
    link = PolicyClient(Path(path))
    print("Server certificate SHA-256", link.pin)
    print("Team user", link.person, "server", link.host)
    require(input("Compare with the trusted administrator. Type MATCH to continue ") == "MATCH", "Cancelled")
    store = Path(os.environ["LOCALAPPDATA"]) / "SecureWorkAI/WindowsPolicy"
    store.mkdir(parents=True, exist_ok=True)
    catalog_path = store / "programs.json"
    catalog = json.loads(catalog_path.read_bytes()) if catalog_path.exists() else []
    print("Local inventory", *catalog, sep="\n  ")
    print("Include Edge and the possible work EXEs. The dashboard chooses which versions may run.")
    while True:
        answer = input("Add installed EXEs from Program Files? [Y / N / CLEAR] ").strip().upper()
        if answer == "CLEAR":
            catalog = []
            continue
        if answer != "Y":
            break
        # Local selections only. Never open or execute these programs.
        paths = QFileDialog.getOpenFileNames(None, "Local program inventory",
                                             os.environ["ProgramFiles"], "Applications (*.exe)")[0]
        if not paths:
            break
        catalog = sorted(set(catalog + paths))
    catalog = [str(Path(path)) for path in catalog if Path(path).is_file()]
    catalog_path.write_text(json.dumps(catalog), encoding="utf8")
    if input("Share the selected EXE names and SHA-256 hashes with the Team administrator? [Y/N] ").strip().upper() == "Y":
        local = windows("Inspect", user, catalog)
        entries = {}
        for entry in local["apps"]:
            filename = Path(entry["path"]).name
            if not re.fullmatch(r"[a-zA-Z0-9_. +()-]{1,85}\.[Ee][Xx][Ee]", filename):
                raise ValueError("Unsupported filename in shared inventory.")
            print(filename, entry["digest"])
            entries[entry["digest"]] = filename
        require(len(entries) <= 36, "Select at most 36 programs for sharing.")
        link.request("pc_catalog", **entries)
        print("Sent selected inventory. Ask the administrator to allow the required apps under PC apps.")
        input("Press Enter after the role has been configured.")
    print("Only EXEs matched by version can be granted. Keep this console open for updates.")
    try:
        status = synchronize(link, user, catalog, mode)
        if mode == "Audit":
            print("Review AppLocker event logs after testing the staff desktop. Then rerun in Enforce mode.")
            return
        print("Switch Windows users without signing this administrator out. Ctrl+C stops sync and keeps the rules.")
        while True:
            time.sleep(15)
            try:
                status = synchronize(link, user, catalog, mode, status)
            except OSError:
                print("Connection or file unavailable. Retaining last applied policy. Retrying in 15 seconds.")
    except KeyboardInterrupt:
        print("Sync stopped. Last applied rules remain.")
    except Exception:
        try:
            link.fetch("error")
        except Exception:
            pass
        raise
    finally:
        app.quit()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        print("Setup stopped.", str(exc) if isinstance(exc, ValueError) else type(exc).__name__)
        sys.exit(1)
