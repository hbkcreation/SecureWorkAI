"""Application entry point for SecureWork AI."""
import logging
import sys
from pathlib import Path
from PySide6.QtCore import QEvent, QObject, QTimer
from PySide6.QtWidgets import QApplication, QWidget
from app.security.network_monitor import NetworkMonitor
from app.security.usb_checker import USBAdapterChecker
from app.ui.dashboard_window import DashboardWindow
from app.ui.login_window import LoginWindow
from app.security.website_filter import SystemProxy
from app.ui import theme
from app.ui.widgets import app_icon
from app.utils.logging_config import configure_logging
from app.security.event_store import DEFAULT_EVENT_DB_PATH


class SecureWorkApplication(QObject):
    def __init__(self, app: QApplication, database_path=DEFAULT_EVENT_DB_PATH,
                 account_store=None, config_dir=None, model_dir=None) -> None:
        super().__init__()
        self.app = app
        project_root = Path(getattr(sys, "securework_home", Path(__file__).resolve().parents[1]))
        self.config_dir = Path(config_dir) if config_dir else project_root / "config"
        self.model_dir = Path(model_dir) if model_dir else project_root / "models"
        self.usb_checker = USBAdapterChecker(policy_path=self.config_dir / "device_policy.json")
        self.network_monitor = NetworkMonitor(usb_checker=self.usb_checker)
        self.database_path = database_path
        self.login_window = LoginWindow(self.show_dashboard, database_path=database_path,
                                        account_store=account_store)
        self.scheduler = None
        self.identity_service = self.login_window.identity_service
        self.identity_session = None
        self.dashboard_window = None
        self.app.installEventFilter(self)
        self._session_timer = QTimer(self)
        self._session_timer.setInterval(30_000)
        self._session_timer.timeout.connect(self._validate_session)

    def eventFilter(self, watched, event) -> bool:
        if self.identity_session is not None and self.dashboard_window is not None:
            interactive = {
                QEvent.Type.MouseButtonPress, QEvent.Type.KeyPress,
                QEvent.Type.Wheel, QEvent.Type.TouchBegin,
            }
            if event.type() in interactive and isinstance(watched, QWidget) and (
                watched is self.dashboard_window or self.dashboard_window.isAncestorOf(watched)
            ):
                try:
                    valid = self.identity_service.has_permission(self.identity_session, "dashboard.view", touch=True)
                except Exception:
                    valid = False
                if not valid:
                    QTimer.singleShot(0, self.logout)
                    return True
        return False

    def _validate_session(self) -> None:
        if self.identity_session is None:
            self._session_timer.stop()
            return
        try:
            valid = self.identity_service.session_is_valid(self.identity_session)
        except Exception:
            valid = False
        if not valid:
            self.logout()

    def show_dashboard(self, login_result=None) -> None:
        self.identity_session = getattr(login_result, "session", None)
        self.login_window.hide()
        self.dashboard_window = DashboardWindow(
            self.logout,
            usb_checker=self.usb_checker,
            network_monitor=self.network_monitor,
            username=self.login_window.username.text().strip(),
            identity_service=self.identity_service,
            identity_session=self.identity_session,
            database_path=self.database_path,
            workspace_config_path=self.config_dir / "workspace_apps.json",
            website_config_path=self.config_dir / "allowed_websites.json",
            email_config_path=self.config_dir / "alert_email.json",
            ids_model_path=self.model_dir / "securework_ids.joblib",
            synthetic_model_path=self.model_dir / "live_synthetic_rf.joblib",
            proxy_backup_path=self.config_dir.parent / "data" / "proxy_backup.json",
        )
        self.dashboard_window.show()
        if self.identity_session is not None:
            self._session_timer.start()
            if self.scheduler is None:
                from app.database.administration import Scheduler
                self.scheduler = Scheduler(self.identity_service)
                self.scheduler.worker.start()

    def logout(self) -> None:
        logging.getLogger(__name__).info("User logged out")
        self._session_timer.stop()
        if self.dashboard_window and self.dashboard_window._monitoring_session_id:
            self.dashboard_window._stop_capture_and_finalize()
        if self.identity_session is not None:
            try:
                self.identity_service.logout(self.identity_session)
            except Exception:
                logging.getLogger(__name__).warning("Could not revoke the local application session")
            self.identity_session = None
        if self.network_monitor.is_active():
            self.network_monitor.stop_capture()
        if self.dashboard_window is not None:
            if self.dashboard_window.close():
                self.dashboard_window.deleteLater()
            self.dashboard_window = None
        self.login_window.identity_session = None
        self.login_window.password.clear()
        self.login_window.show()

    def shutdown(self) -> None:
        """Ensure no capture worker remains when the application exits."""
        if self.dashboard_window:
            self.logout()
            self.login_window.hide()
        if self.scheduler:
            self.scheduler.close()
            self.scheduler = None
        if self.identity_session is not None:
            try:
                self.identity_service.logout(self.identity_session)
            except Exception:
                logging.getLogger(__name__).warning("Could not revoke the local application session")
            self.identity_session = None
        if self.network_monitor.is_active():
            self.network_monitor.stop_capture()


def main() -> int:
    from app.database.recovery import exclusive
    from app.database.manager import DatabaseError, _validate_db_path
    from app.database.setup import require_current
    import sqlite3
    try:
        path = _validate_db_path(DEFAULT_EVENT_DB_PATH)
        if not path.exists():
            raise DatabaseError("Missing database. For a clean install run python -m app.database.setup. "
                                "For existing data follow docs/PRODUCTION_MIGRATION_GUIDE.md.")
        with exclusive(path):
            require_current(path)
            return _run()
    except (DatabaseError, OSError, sqlite3.Error) as exc:
        message = str(exc) if isinstance(exc, DatabaseError) else type(exc).__name__
        print(f"Desktop stopped. {message}")
        return 1


def _run():
    configure_logging()
    try:
        SystemProxy().restore()  # a crash may have left the website-filter proxy setting behind
    except Exception:
        logging.getLogger(__name__).exception("Could not restore proxy settings at start-up")
    logger = logging.getLogger(__name__)
    app = QApplication(sys.argv)
    app.setApplicationName("SecureWork AI")
    app.setWindowIcon(app_icon())
    theme.apply(theme.saved_mode(), save=False)
    application = SecureWorkApplication(app)
    app.aboutToQuit.connect(application.shutdown)
    application.login_window.show()
    logger.info("SecureWork AI started")
    return app.exec()


if __name__ == "__main__":
    raise SystemExit(main())
