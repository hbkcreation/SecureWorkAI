import os
import tempfile
import unittest
from pathlib import Path
from app.security.auth import LocalAccountStore

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")


class MainEntryTests(unittest.TestCase):
    def test_main_module_imports_and_logout_works(self):
        from PySide6.QtWidgets import QApplication
        with tempfile.TemporaryDirectory() as temporary:
            isolated_db = Path(temporary) / "events.db"
            import app.main as main
            qapp = QApplication.instance() or QApplication([])
            synthetic_store = LocalAccountStore(Path(temporary) / "synthetic-accounts.json")
            application = main.SecureWorkApplication(qapp, database_path=isolated_db,
                                                     account_store=synthetic_store,
                                                     config_dir=Path(temporary) / "config",
                                                     model_dir=Path(temporary) / "models")
            application.show_dashboard()
            self.assertIsNotNone(application.dashboard_window)
            application.logout()
            self.assertIsNone(application.dashboard_window)
            application.shutdown()


if __name__ == "__main__":
    unittest.main()
