import os
import re
import stat
import subprocess
from contextlib import contextmanager
from hashlib import file_digest
from pathlib import Path
from urllib.parse import urlsplit


def valid_site(url):
    try:
        u = urlsplit(url)
        return bool(
            url.startswith("https://")
            and re.fullmatch(r"https://[A-Za-z0-9./_~%-]+", url)
            and u.hostname
            and u.netloc == u.hostname
            and ".." not in u.hostname
            and re.fullmatch(r"[a-z0-9][a-z0-9.-]*", u.hostname)
            and not re.search(r"%(?![a-fA-F0-9]{2})|%0[ad]", url, re.I)
        )
    except ValueError:
        return False


@contextmanager
def reviewed(path):
    p = Path(path)
    if (
        not p.is_absolute()
        or p.drive.startswith("\\")
        or ":" in str(p)[2:]
        or ".." in p.parts
        or p.suffix.lower() != ".exe"
        or p.resolve(strict=True) != p
    ):
        raise ValueError("Select a local EXE")
    if any(
        x.is_symlink()
        or getattr(x.stat(follow_symlinks=False), "st_file_attributes", 0)
        & stat.FILE_ATTRIBUTE_REPARSE_POINT
        for x in [p, *p.parents]
    ):
        raise ValueError("Links are not allowed")
    if os.name == "nt":
        import ctypes
        import msvcrt
        from ctypes import wintypes as w

        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        create = kernel.CreateFileW
        create.argtypes = [
            w.LPCWSTR,
            w.DWORD,
            w.DWORD,
            w.LPVOID,
            w.DWORD,
            w.DWORD,
            w.HANDLE,
        ]
        create.restype = w.HANDLE
        # Permit reads only, holding the same executable through CreateProcess.
        handle = create(str(p), 0x80000000, 1, None, 3, 0, None)
        if handle == w.HANDLE(-1).value:
            raise ctypes.WinError(ctypes.get_last_error())
        stream = os.fdopen(
            msvcrt.open_osfhandle(handle, os.O_RDONLY | os.O_BINARY), "rb"
        )
    else:
        stream = p.open("rb")
    with stream:
        if stream.read(2) != b"MZ":
            raise ValueError("Not a Windows executable")
        stream.seek(0)
        yield file_digest(stream, "sha256").hexdigest()


def open_item(client, item, path=None):
    def authorize(value):
        response = client.request("authorize", id=item["id"], target=value)
        if response.get("grant") != item:
            raise PermissionError("Policy changed")

    if item["kind"] == "site" and valid_site(item["target"]):
        authorize(item["target"])
        os.startfile(item["target"])
    elif item["kind"] == "app":
        with reviewed(path) as checksum:
            authorize(checksum)
            if checksum != item["target"]:
                raise PermissionError("Version mismatch")
            env = {
                k: v
                for k, v in os.environ.items()
                if not k.upper().startswith(("SECUREWORK_", "PGPASSWORD"))
            }
            subprocess.Popen(
                [str(path)], cwd=str(Path(path).parent), env=env, shell=False
            )
    else:
        raise ValueError()
    client.request("opened", id=item["id"])
