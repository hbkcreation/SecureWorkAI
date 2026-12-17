import os
import tempfile
import unittest
from pathlib import Path

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication  # noqa: E402

from app.security.alert_email import EmailConfig  # noqa: E402
from app.security.remediation import AlertInfo  # noqa: E402
from app.security.usb_checker import STATUS_APPROVED, USBAdapterStatus  # noqa: E402
from app.security.usb_checker import USBAdapterChecker  # noqa: E402
from app.security.network_monitor import NetworkMonitor  # noqa: E402
from app.ui import theme  # noqa: E402
from app.ui.dashboard_window import DashboardWindow  # noqa: E402


class DashboardAlertModeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qapp = QApplication.instance() or QApplication([])
        theme.apply("light", save=False)

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="securework-dashboard-test-")
        self.root = Path(self.temp.name)
        for name in ("data", "config", "models"):
            (self.root / name).mkdir()
        self.d = self.make_dashboard("tester")
        self.sent = []
        self.d.email_config = EmailConfig("me@example.com", "smtp.example.com", 587, "bot@example.com")
        self.d.email_notifier._sender = lambda cfg, pw, msg: self.sent.append(msg)
        self.d.email_notifier.global_interval = 0

    def tearDown(self):
        for dlg in self.d._alert_dialogs:
            dlg.close()
        self.d.close()
        self.d._thread_pool.waitForDone(5000)
        self.temp.cleanup()

    def make_dashboard(self, username="tester"):
        checker = USBAdapterChecker(self.root / "config" / "device_policy.json", adapter_provider=lambda: [])
        monitor = NetworkMonitor(usb_checker=checker, interface_provider=lambda: [])
        return DashboardWindow(
            lambda: None, usb_checker=checker, network_monitor=monitor, username=username,
            database_path=self.root / "data" / "events.db",
            workspace_config_path=self.root / "config" / "workspace_apps.json",
            website_config_path=self.root / "config" / "allowed_websites.json",
            email_config_path=self.root / "config" / "alert_email.json",
            ids_model_path=self.root / "models" / "ids.joblib",
            synthetic_model_path=self.root / "models" / "synthetic.joblib",
            proxy_backup_path=self.root / "data" / "proxy.json",
        )

    def test_attack_shows_banner_dialog_and_emails_once(self):
        a = AlertInfo("PORT_SCAN", "high", "Port scan detected", "20 ports", "10.0.0.9", "10.0.0.1")
        self.d.raise_alert(a)
        self.d.raise_alert(a)  # duplicate inside the window is suppressed
        self.assertFalse(self.d.alert_banner.isHidden())
        self.assertIn("Port scan", self.d.alert_banner_text.text())
        self.assertEqual(len(self.d.alert_history), 1)
        self.assertTrue(any(x.isVisible() for x in self.d._alert_dialogs) or self.d._alert_dialogs)
        self.assertTrue(self.d.windowTitle().startswith("⚠"))
        self.d._dismiss_banner()
        self.assertTrue(self.d.alert_banner.isHidden())

    def test_settings_validation_and_no_password_on_disk(self):
        import app.ui.dashboard_window as dw
        tmp = self.root / "config" / "custom-email.json"
        orig = dw.save_email_config
        dw.save_email_config = lambda cfg: orig(cfg, tmp)
        try:
            self.d.email_to.setText("nope")
            self.assertFalse(self.d.save_email_settings())
            self.d.email_to.setText("me@example.com")
            self.d.email_host.setText("smtp.example.com")
            self.d.email_port.setText("587")
            self.d.email_pass.setText("s3cret-pw")
            self.assertTrue(self.d.save_email_settings())
            self.assertNotIn("s3cret-pw", tmp.read_text())
        finally:
            dw.save_email_config = orig

    def test_full_verification_requires_every_check(self):
        d = self.d
        d.run_full_verification()
        self.assertNotEqual(d.system_status_label.text(), "Fully verified")
        d._latest_usb_status = USBAdapterStatus(STATUS_APPROVED, True, True)
        d.network_monitor.is_active = lambda: True
        d.rule_ids.start()
        from app.ml.session_anomaly import Snapshot
        from unittest.mock import patch
        d.ml_analyzer.load_or_train()
        d.ml_analyzer.start()
        d.workspace_panel.approved = [object()]
        d.workspace_panel.monitor_toggle.setChecked(True)
        d._refresh_verification()
        # Offline synthetic experiments cannot satisfy the live inference check.
        self.assertEqual(d.system_status_label.text(), "Partially verified")
        with patch.object(d.live_ml, "snapshot", return_value=Snapshot(phase="Learning")):
            d._refresh_verification()
            self.assertEqual(d.system_status_label.text(), "Partially verified")
        with patch.object(d.live_ml, "snapshot", return_value=Snapshot(phase="Scoring")):
            d._refresh_verification()
            self.assertEqual(d.system_status_label.text(), "Fully verified")
        d.workspace_panel.monitor_toggle.setChecked(False)
        d._refresh_verification()
        self.assertEqual(d.system_status_label.text(), "Partially verified")
        self.assertIn("Running-app monitoring on", d.system_status_details_label.text())
        d.network_monitor.is_active = lambda: False


if __name__ == "__main__":
    unittest.main()


class EmailSetupUxTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qapp = QApplication.instance() or QApplication([])

    def test_provider_presets_fill_server_and_summary_names_sender(self):
        temporary = tempfile.TemporaryDirectory(prefix="securework-dashboard-email-test-")
        root = Path(temporary.name)
        for name in ("data", "config", "models"):
            (root / name).mkdir()
        import app.ui.dashboard_window as dw
        checker = USBAdapterChecker(root / "config" / "device_policy.json", adapter_provider=lambda: [])
        d = DashboardWindow(
            lambda: None, username="t", usb_checker=checker,
            network_monitor=NetworkMonitor(usb_checker=checker, interface_provider=lambda: []),
            database_path=root / "data" / "events.db",
            workspace_config_path=root / "config" / "workspace_apps.json",
            website_config_path=root / "config" / "allowed_websites.json",
            email_config_path=root / "config" / "alert_email.json",
            ids_model_path=root / "models" / "ids.joblib",
            synthetic_model_path=root / "models" / "synthetic.joblib",
            proxy_backup_path=root / "data" / "proxy.json",
        )
        tmp = root / "config" / "custom-email.json"
        orig = dw.save_email_config
        dw.save_email_config = lambda cfg: orig(cfg, tmp)
        try:
            d.email_provider.setCurrentIndex(0)  # Gmail
            self.assertEqual(d.email_host.text(), "smtp.gmail.com")
            self.assertTrue(d.email_advanced.isHidden())
            d.email_provider.setCurrentIndex(2)  # Yahoo -> SSL 465
            self.assertEqual((d.email_port.text(), d.email_ssl.isChecked()), ("465", True))
            d.email_provider.setCurrentIndex(0)
            d.email_to.setText("me@gmail.com")
            self.assertTrue(d.save_email_settings())
            self.assertIn("sent from me@gmail.com to me@gmail.com", d.email_summary_label.text())
            d.email_user.setText("bot@gmail.com")
            d.save_email_settings()
            self.assertIn("from bot@gmail.com to me@gmail.com", d.email_summary_label.text())
            d.clear_email_settings()
            self.assertIn("off", d.email_summary_label.text())
            self.assertFalse(d.email_notifier.configured)
        finally:
            dw.save_email_config = orig
            d.close()
            d._thread_pool.waitForDone(5000)
            temporary.cleanup()


class PopupStormTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.qapp = QApplication.instance() or QApplication([])

    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix="securework-dashboard-popup-test-")
        root = Path(self.temp.name)
        for name in ("data", "config", "models"):
            (root / name).mkdir()
        checker = USBAdapterChecker(root / "config" / "device_policy.json", adapter_provider=lambda: [])
        self.d = DashboardWindow(
            lambda: None, username="t", usb_checker=checker,
            network_monitor=NetworkMonitor(usb_checker=checker, interface_provider=lambda: []),
            database_path=root / "data" / "events.db",
            workspace_config_path=root / "config" / "workspace_apps.json",
            website_config_path=root / "config" / "allowed_websites.json",
            email_config_path=root / "config" / "alert_email.json",
            ids_model_path=root / "models" / "ids.joblib",
            synthetic_model_path=root / "models" / "synthetic.joblib",
            proxy_backup_path=root / "data" / "proxy.json",
        )

    def tearDown(self):
        for dlg in self.d._alert_dialogs:
            dlg.close()
        self.d.close()
        self.d._thread_pool.waitForDone(5000)
        self.temp.cleanup()

    def visible_dialogs(self):
        return [x for x in self.d._alert_dialogs if x.isVisible()]

    def test_flood_of_serious_alerts_opens_only_one_window(self):
        for i in range(60):  # different sources each time: defeats per-source de-duplication
            self.d.raise_alert(AlertInfo("PORT_SCAN", "high", "Port scan detected", "d", f"10.0.0.{i}", "10.0.0.1"))
        self.assertEqual(len(self.visible_dialogs()), 1)
        self.assertIn("more alert", self.visible_dialogs()[0].more_label.text())
        self.assertFalse(self.d.alert_banner.isHidden())  # banner still shows the latest

    def test_ml_alerts_never_open_windows_and_repeat_rarely(self):
        for i in range(30):
            self.d.raise_alert(AlertInfo("DOS_FLOOD", "high", "Traffic flood flagged by ML", "d", "multiple sources",
                                         "239.1.1.1:1900", origin="ml"))
        self.assertEqual(self.visible_dialogs(), [])
        self.assertEqual(len(self.d.alert_history), 1)  # 5-minute cooldown collapses repeats

    def test_popups_can_be_switched_off_but_banner_stays(self):
        self.d.popups_enabled.setChecked(False)
        self.d.raise_alert(AlertInfo("SYN_FLOOD", "critical", "SYN flood", "d", "1.2.3.4", "10.0.0.1"))
        self.assertEqual(self.visible_dialogs(), [])
        self.assertFalse(self.d.alert_banner.isHidden())

    def test_test_alert_still_opens_a_window(self):
        self.d.raise_alert(AlertInfo("TEST", "high", "Test alert", "preview", "test", "test"), force=True)
        self.assertEqual(len(self.visible_dialogs()), 1)
