"""Run only against a newly created private loopback cluster."""

import os
import secrets
import socket
import subprocess
import sys
import tempfile
from pathlib import Path

engine = Path("release/pg-test/engine/bin").resolve()


def run(*args):
    subprocess.run(args, check=True, stdout=subprocess.DEVNULL)


with tempfile.TemporaryDirectory(dir="release/pg-test") as tmp:
    root = Path(tmp).resolve()
    pw = secrets.token_hex(28)
    key = root / "pw"
    key.write_text(pw + "\n")
    data = root / "data"
    run(
        engine / "initdb.exe",
        "-D",
        data,
        "-U",
        "postgres",
        "-E",
        "UTF8",
        "--locale=C",
        "--auth=scram-sha-256",
        "--pwfile=" + str(key),
    )
    key.unlink()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    ctl = [engine / "pg_ctl.exe", "-D", data, "-w"]
    run(*ctl, "-l", root / "pg.log", "-o", f"-p {port} -h 127.0.0.1", "start")
    try:
        os.environ["SW_TEST_EMPTY_PG"] = (
            f"postgresql://postgres:{pw}@127.0.0.1:{port}/postgres"
        )
        sys.exit(
            subprocess.call(
                [
                    sys.executable,
                    "-m",
                    "pytest",
                    "-q",
                    "team_tests",
                    "--basetemp",
                    str(root / "cases"),
                ]
            )
        )
    finally:
        run(*ctl, "-m", "fast", "stop")
