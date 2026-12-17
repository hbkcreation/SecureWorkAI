"""Disposable administrator review of an exact USB Wi-Fi identity, with no capture."""
import json
import os
import time
from unittest.mock import patch

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication, QMessageBox
from app.main import SecureWorkApplication
from app.security.auth import LocalAccountStore
from app.security.device_management import DeviceManagementService
from app.security.identity import AuthorizationError
from app.security.network_monitor import NetworkMonitor
from app.security.usb_checker import USBAdapterChecker
from test_administration import AdminFixture, PASSWORD


class AdapterTrustTests(AdminFixture):
    def setUp(self):
        super().setUp()
        self.devices = DeviceManagementService(self.path, self.identity)
        self.raw = r"USB\LAB\LAB1"
        self.ids = {"windows_pnp": self.raw}
        self.key = self.devices.register_device(self.actor, self.ids, classification="network_adapter")
        self.guid = "{22222222-aaaa-bbbb-cccc-222222222222}"
        self.wifi = dict(InterfaceDescription="Test Wireless USB", NdisPhysicalMedium=9,
                         InterfaceGuid=self.guid, PNPDeviceID=self.raw, HardwareInterface=True, Virtual=False)
        self.interfaces = [dict(name="Wi-Fi 3", capture_name=r"\Device\NPF_" + self.guid,
                                description="Test Wireless USB", interface_id=self.guid)]
        self.config = self.root/"config"
        self.config.mkdir(exist_ok=True)
        self.policy = self.config/"device_policy.json"
        self.policy.write_text(json.dumps({"approved_usb_wifi_adapters": [{"device_id": self.raw}]}))

    def test_unprivileged_disconnected_changed_or_revoked_device_cannot_be_trusted(self):
        self.identity.create_user(self.actor, "Reader", PASSWORD)
        reader = self.identity.login("Reader", PASSWORD).session
        with self.assertRaises(AuthorizationError):
            self.devices.trust_connected_adapter(reader, self.key, self.raw)
        with self.assertRaises(PermissionError):
            self.devices.trust_connected_adapter(self.actor, self.key, r"USB\OTHER")
        self.devices.set_connection(self.actor, self.key, False)
        with self.assertRaises(PermissionError):
            self.devices.trust_connected_adapter(self.actor, self.key, self.raw)
        self.devices.set_connection(self.actor, self.key, True)
        self.devices.set_device_status(self.actor, self.key, restriction_status="blocked")
        with self.assertRaises(PermissionError):
            self.devices.trust_connected_adapter(self.actor, self.key, self.raw)
        self.identity.logout(self.actor)
        with self.assertRaises(AuthorizationError):
            self.devices.trust_connected_adapter(self.actor, self.key, self.raw)

    def test_restricting_policy_rolls_back_both_changes_and_success_audit(self):
        self.devices.create_policy(self.actor, "lab", "device", str(self.key), "restrict")
        with self.assertRaisesRegex(PermissionError, "policy"):
            self.devices.trust_connected_adapter(self.actor, self.key, self.raw)
        d = self.devices.lookup_device(self.actor, self.ids)
        self.assertEqual((d["trust_status"], d["restriction_status"]), ("untrusted", "restricted"))
        with self.assertRaises(PermissionError):
            self.devices.authorize_capture(self.actor, self.raw)
        history = self.devices.device_history(self.actor, self.key)
        self.assertFalse(any(h["activity_type"] in ("trust_changed","restriction_changed") for h in history))

    def test_review_rechecks_hardware_and_refuses_name_only_or_override(self):
        checker = USBAdapterChecker(self.policy, adapter_provider=lambda: [self.wifi])
        monitor = NetworkMonitor(checker, interface_provider=lambda: self.interfaces)
        selected = monitor.discover_interfaces()[0]
        self.assertTrue(selected.approved)
        monitor.verify_trust_target(selected, self.raw)
        with self.assertRaises(PermissionError):
            monitor.verify_trust_target(selected, r"USB\OTHER")
        self.policy.write_text(json.dumps({"approved_usb_wifi_adapters":[{"name":"Test Wireless USB"}]}))
        with self.assertRaisesRegex(PermissionError,"exact device"):
            monitor.verify_trust_target(selected, self.raw)
        self.policy.write_text(json.dumps({"approved_usb_wifi_adapters":[{"device_id":self.raw}],
                                           "allow_unapproved_interface_monitoring":True}))
        with self.assertRaises(PermissionError):
            monitor.verify_trust_target(selected, self.raw)

    def test_network_button_cancel_confirm_reconnect_and_sign_in_again(self):
        qt = QApplication.instance() or QApplication([])

        def wait_for(condition):
            deadline = time.monotonic()+15
            while not condition():
                qt.processEvents()
                time.sleep(.01)
                self.assertLess(time.monotonic(), deadline)

        with patch.object(USBAdapterChecker, "_enumerate_windows_adapters", return_value=[self.wifi]), \
             patch.object(NetworkMonitor, "_scapy_interface_provider", return_value=self.interfaces), \
             patch.object(NetworkMonitor, "start_capture") as capture:
            app = SecureWorkApplication(qt,self.path,LocalAccountStore(self.root/"accounts.json"),
                                        self.config,self.root/"models")
            login = app.login_window
            try:
                for first in (True,False):
                    login.show()
                    login.username.setText("Admin")
                    login.password.setText(PASSWORD)
                    login._login()
                    dash = app.dashboard_window
                    dash._show_page(1)
                    wait_for(lambda: not dash._network_action_busy and dash._observed_usb_device_id == self.key)
                    self.assertTrue(dash.network_interface_combo.currentData().approved)
                    if first:
                        self.assertIn("untrusted",dash.adapter_trust_label.text())
                        self.assertTrue(dash.trust_adapter_button.isVisible())
                        with patch.object(QMessageBox,"exec",return_value=QMessageBox.No) as prompt:
                            dash.trust_adapter_button.click()
                            prompt.assert_called_once()
                        with self.assertRaises(PermissionError):
                            self.devices.authorize_capture(self.actor, self.raw)
                        with patch.object(QMessageBox,"exec",return_value=QMessageBox.Yes):
                            dash.trust_adapter_button.click()
                        wait_for(lambda: not dash._network_action_busy)
                    self.assertTrue(dash.trust_adapter_button.isHidden(),dash.network_error_label.text())
                    self.assertIn("trusted, unrestricted",dash.adapter_trust_label.text())
                    self.assertEqual(self.devices.authorize_capture(self.actor,self.raw),self.key)
                    capture.assert_not_called()
                    app.logout()
                    self.assertTrue(QThreadPool.globalInstance().waitForDone(15000))
                    qt.processEvents()
            finally:
                app.shutdown()
                login.close()
                self.assertTrue(QThreadPool.globalInstance().waitForDone(15000))
                qt.processEvents()
