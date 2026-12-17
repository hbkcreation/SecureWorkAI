"""Per-user folder install from a fully extracted Team ZIP. No admin rights required."""

import ctypes as ct
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

SOURCE = Path(__file__).resolve().parent
APP = "SecureWork_Team.exe"


def safe(path):
    for part in (path, *path.parents):
        if (
            os.path.lexists(part)
            and part.lstat().st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT
        ):
            raise OSError("Choose a local folder without links")
    if (
        not path.is_absolute()
        or path.drive.startswith("\\")
        or ".." in path.parts
        or ":" in str(path)[2:]
    ):
        raise OSError("Unsafe installation path")


def guid(value):
    return (ct.c_byte * 16).from_buffer_copy(uuid.UUID(value).bytes_le)


def shortcut(path, target, create):
    """Use the Windows Shell Link and PersistFile interfaces."""
    safe(path)
    ole = ct.OleDLL("ole32")
    pointer, string = ct.c_void_p, ct.c_wchar_p
    link, persist = pointer(), pointer()

    def invoke(obj, slot, types=(), *args):
        vtable = ct.cast(obj, ct.POINTER(ct.POINTER(pointer))).contents
        fn = ct.WINFUNCTYPE(ct.HRESULT, pointer, *types)(vtable[slot])
        return fn(obj, *args)

    ole.CoInitialize(None)
    try:
        ole.CoCreateInstance(
            guid("00021401-0000-0000-C000-000000000046"),
            None,
            1,
            guid("000214F9-0000-0000-C000-000000000046"),
            ct.byref(link),
        )
        invoke(
            link,
            0,
            (pointer, pointer),
            guid("0000010b-0000-0000-C000-000000000046"),
            ct.byref(persist),
        )
        if create:
            if path.exists():
                raise FileExistsError(path)
            invoke(link, 20, (string,), str(target))
            invoke(link, 9, (string,), str(target.parent))
            invoke(persist, 6, (string, ct.c_int), str(path), 1)
        elif path.is_file():
            invoke(persist, 5, (string, ct.c_uint), str(path), 0)
            buf = ct.create_unicode_buffer(32768)
            invoke(
                link, 3, (string, ct.c_int, pointer, ct.c_uint), buf, len(buf), None, 4
            )
            if buf.value and Path(buf.value) == target:
                path.unlink()
    finally:
        for obj in (persist, link):
            if obj:
                ct.WINFUNCTYPE(ct.c_ulong, pointer)(
                    ct.cast(obj, ct.POINTER(ct.POINTER(pointer))).contents[2]
                )(obj)
        ole.CoUninitialize()


def digest(file):
    with file.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inventory():
    manifest = SOURCE / "inventory.json"
    items = json.loads(manifest.read_bytes())
    items["inventory.json"] = digest(manifest)
    for key, expected in items.items():
        if Path(key).drive or Path(key).root or ".." in Path(key).parts or ":" in key:
            raise ValueError("Invalid inventory")
        safe(SOURCE / key)
        if digest(SOURCE / key) != expected:
            raise ValueError("File mismatch in extracted package")
    return items


def install(folder, links, items):
    for entry in (folder, *links):
        safe(entry)
        if entry.exists():
            raise FileExistsError(
                "Existing installation or shortcut. Nothing overwritten."
            )
    folder.mkdir(parents=True)
    for key, expected in items.items():
        target = folder / key
        target.parent.mkdir(parents=True, exist_ok=True)
        with (SOURCE / key).open("rb") as src, target.open("xb") as dest:
            shutil.copyfileobj(src, dest)
        if digest(target) != expected:
            raise OSError("Copy verification failed")
    for path in links:
        shortcut(path, folder / APP, True)


def remove(folder, links, items):
    safe(folder)
    if folder.resolve() == SOURCE:
        raise OSError("Run removal from the original extracted ZIP.")
    for link in links:
        shortcut(link, folder / APP, False)
    directories = {folder}
    for key, expected in items.items():
        path = folder / key
        safe(path)
        if path.is_file() and digest(path) == expected:
            path.unlink()
        directories.update(d for d in path.parents if d.is_relative_to(folder))
    for directory in sorted(directories, key=lambda d: len(d.parts), reverse=True):
        if directory.is_dir() and not any(directory.iterdir()):
            directory.rmdir()


def main():
    items = inventory()
    if sys.argv[1:] == ["--verify"]:
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            folder = base / "Programs" / "SecureWork Team"
            links = [base / "menu.lnk", base / "desktop.lnk"]
            install(folder, links, items)
            assert all(p.is_file() for p in links)
            try:
                install(folder, links, items)
            except FileExistsError:
                pass
            else:
                raise AssertionError("Duplicate installation")
            subprocess.run([folder / APP, "--verify"], cwd=folder, check=True)
            keep = folder / "unrelated.txt"
            keep.write_text("keep")
            remove(folder, links, items)
            assert list(folder.iterdir()) == [keep] and not any(
                p.exists() for p in links
            )
            print(
                "PASS installation, shortcuts, duplicate refusal and selective removal"
            )
        return
    if len(sys.argv) > 1:
        raise SystemExit(2)
    folder = Path(os.environ["LOCALAPPDATA"]) / "Programs" / "SecureWork Team"

    def special(index):
        buf = ct.create_unicode_buffer(32768)
        if ct.windll.shell32.SHGetFolderPathW(None, index, None, 0, buf) != 0:
            raise OSError("Windows folder unavailable")
        return Path(buf.value)

    links = [
        special(2) / "SecureWork Team.lnk",
        special(16) / "SecureWork Team Desktop.lnk",
    ]
    print("SecureWork Team 1.0.77", folder)
    if folder.exists():
        if (
            input(
                "Close Team and type UNINSTALL to remove unchanged application files only. "
            )
            == "UNINSTALL"
        ):
            remove(folder, links, items)
            print("Unchanged program files removed. Private profiles preserved.")
    elif (
        input("Type INSTALL for per-user installation and a Start menu shortcut. ")
        == "INSTALL"
    ):
        if input("Type YES for a desktop icon too. ") != "YES":
            links.pop()
        install(folder, links, items)
        print("Installed. Read docs/TEAM_DEPLOYMENT.md for server setup.")


if __name__ == "__main__":
    main()
