"""Fixed entry points for the private per-user Windows distribution."""
import os
from pathlib import Path
import sys
import tempfile

ROOT=Path(__file__).resolve().parent
sys.path.insert(0,str(ROOT))
action=sys.argv[1] if len(sys.argv)>1 else ""
if action not in {"","--verify","--setup","--upgrade","--recover"}:
    raise SystemExit("Unknown option")
for key in list(os.environ):
    if key.startswith("SECUREWORK_") and key != "SECUREWORK_SMTP_PASSWORD":
        os.environ.pop(key)
if action == "--verify":
    sys.argv=sys.argv[:1]
    from scripts.release_smoke import smoke
    os.environ.pop("SECUREWORK_SMTP_PASSWORD",None)
    with tempfile.TemporaryDirectory(prefix="sw-smoke-") as tmp:
        os.chdir(tmp)
        try:
            smoke(ROOT)
        finally:
            import logging
            logging.shutdown()
            os.chdir(ROOT)
    raise SystemExit(0)
home=Path(os.environ["LOCALAPPDATA"])/"SecureWorkAI"/"Desktop"
home.mkdir(parents=True,exist_ok=True)
sys.securework_home=home
os.chdir(home)
os.environ["SECUREWORK_EVENT_DB_PATH"]=str(home/"data"/"security_events.db")
os.environ["SECUREWORK_ACCOUNT_STORE_PATH"]=str(home/"data"/"accounts.json")
sys.argv=sys.argv[:1]
if action=="--recover":
    from app.database.recovery import main
elif action in ("--setup","--upgrade") or not Path(os.environ["SECUREWORK_EVENT_DB_PATH"]).exists():
    from app.database.setup import main as setup
    if action=="--upgrade":
        sys.argv.append("--upgrade")
    if not action and input("New installation only. Type SETUP to create the first administrator: ")!="SETUP":
        raise SystemExit(2)
    if setup():
        raise SystemExit("Setup stopped. See INSTALLATION_GUIDE.md")
    if action:
        raise SystemExit(0)
    from app.main import main
else:
    from app.main import main
raise SystemExit(main())
