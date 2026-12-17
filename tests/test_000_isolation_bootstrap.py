"""Set process-wide disposable paths before unittest imports application modules."""
from __future__ import annotations

import atexit
import os
from pathlib import Path
import shutil
import tempfile
import unittest  # ensures focused runs also activate the production-path guard

from app.database.manager import _validate_db_path
from app.security.test_isolation import PROJECT_ROOT, ProtectedTestPathError


_ROOT = Path(tempfile.mkdtemp(prefix="securework-test-isolation-"))
_OLD_ENV = {key: os.environ.get(key) for key in (
    "SECUREWORK_TEST_MODE", "SECUREWORK_TEST_ROOT", "SECUREWORK_EVENT_DB_PATH",
    "SECUREWORK_ACCOUNT_STORE_PATH", "SECUREWORK_TEST_CONFIG_DIR",
    "SECUREWORK_TEST_DATA_DIR", "SECUREWORK_TEST_MODEL_DIR", "SECUREWORK_IDS_MODEL_PATH",
    "SECUREWORK_SMTP_PASSWORD",
)}
os.environ["SECUREWORK_TEST_MODE"] = "1"
os.environ["SECUREWORK_TEST_ROOT"] = str(_ROOT)
os.environ["SECUREWORK_EVENT_DB_PATH"] = str(_ROOT / "data" / "security_events.db")
os.environ["SECUREWORK_ACCOUNT_STORE_PATH"] = str(_ROOT / "data" / "accounts.json")
os.environ["SECUREWORK_TEST_CONFIG_DIR"] = str(_ROOT / "config")
os.environ["SECUREWORK_TEST_DATA_DIR"] = str(_ROOT / "data")
os.environ["SECUREWORK_TEST_MODEL_DIR"] = str(_ROOT / "models")
os.environ["SECUREWORK_IDS_MODEL_PATH"] = str(_ROOT / "models" / "ids.joblib")
os.environ.pop("SECUREWORK_SMTP_PASSWORD", None)


def _cleanup() -> None:
    resolved = _ROOT.resolve()
    temp_root = Path(tempfile.gettempdir()).resolve()
    if (resolved.parent != temp_root or not resolved.name.startswith("securework-test-isolation-")
            or not resolved.exists()):
        return
    shutil.rmtree(resolved)
    for key, value in _OLD_ENV.items():
        if value is None:
            os.environ.pop(key, None)
        else:
            os.environ[key] = value


atexit.register(_cleanup)


class IsolationBootstrapTests(unittest.TestCase):
    def test_process_paths_are_disposable(self):
        self.assertEqual(Path(os.environ["SECUREWORK_EVENT_DB_PATH"]).parent.parent, _ROOT)
        self.assertEqual(Path(os.environ["SECUREWORK_ACCOUNT_STORE_PATH"]).parent.parent, _ROOT)
        self.assertEqual(Path(os.environ["SECUREWORK_TEST_CONFIG_DIR"]).parent, _ROOT)
        self.assertEqual(Path(os.environ["SECUREWORK_TEST_MODEL_DIR"]).parent, _ROOT)

    def test_production_database_paths_fail_closed(self):
        with self.assertRaises(ProtectedTestPathError):
            _validate_db_path(PROJECT_ROOT / "data" / "security_events.db")
