"""Isolated Windows launcher. No dynamic module or command parameters."""

import os
import sys
import tempfile
from pathlib import Path

root = Path(__file__).resolve().parent
sys.path.insert(0, str(root))
option = sys.argv[1] if len(sys.argv) > 1 else ""
sys.argv = sys.argv[:1]


def verify():
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    import hashlib
    import json

    for path, digest in json.loads((root / "inventory.json").read_bytes()).items():
        with (root / path).open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise RuntimeError("Modified package file")
    from psycopg import pq
    from PySide6.QtWidgets import QApplication

    from app.security.identity import IdentityService
    from team.gui import Window
    from team.smoke import exercise

    assert pq.version() and IdentityService
    with tempfile.TemporaryDirectory() as temp:
        lab = Path(temp)
        exercise(lab)
        _app = QApplication([])
        w = Window(lab / "Client")
        assert w.client and w.client.host == "127.0.0.1"
        w.close()
    print(
        "PASS inventory, Qt, local identity imports, PostgreSQL driver and isolated HTTPS workflow"
    )


if option == "--verify":
    verify()
elif option in ("--init", "--server"):
    from team.api import Denied
    from team.server import main

    try:
        main(option)
    except (Denied, FileExistsError, FileNotFoundError) as e:
        print(str(e))
        raise SystemExit(1)
    except Exception as e:
        print(
            "Server setup or startup failed.",
            type(e).__name__,
            "Check the profile and database configuration.",
        )
        raise SystemExit(1)
elif not option:
    os.environ.pop("SECUREWORK_TEAM_DATABASE_URL", None)
    from team.gui import run

    raise SystemExit(run())
else:
    raise SystemExit(2)
