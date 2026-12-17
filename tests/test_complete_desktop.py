"""One private application root from first run through offline restoration."""
import os
import sys
import platform
import tempfile
import time
import unittest
from pathlib import Path
from unittest.mock import patch
import psutil
os.environ.setdefault("QT_QPA_PLATFORM","offscreen")
from PySide6.QtCore import QThreadPool
from PySide6.QtWidgets import QApplication
from app.database.administration import Administration
from app.database.console import Console
from app.database.setup import provision
from app.main import SecureWorkApplication, NetworkMonitor, USBAdapterChecker
from app.ml.live_synthetic import train
from app.security.auth import LocalAccountStore
from app.security.workspace_apps import WorkspaceApp
from test_administration import PASSWORD
import test_final_workflow


class CompleteDesktop(unittest.TestCase):
    def test_desktop_to_recovery(self):
        proc=psutil.Process()
        started=time.perf_counter()
        cpu_start=time.process_time()
        samples={}
        def mark(label,fn):
            t=time.perf_counter()
            result=fn()
            samples[label]=round((time.perf_counter()-t)*1000,2)
            return result

        qt=QApplication.instance() or QApplication([])
        def wait(check):
            end=time.monotonic()+30
            while not check():
                qt.processEvents()
                time.sleep(.003)
                self.assertLess(time.monotonic(),end)

        with tempfile.TemporaryDirectory() as temp, patch.object(NetworkMonitor,"discover_interfaces",return_value=[]), \
                patch.object(USBAdapterChecker,"_enumerate_windows_adapters",return_value=[]):
            root=Path(temp)
            self.path=root/"data"/"app.db"
            store=LocalAccountStore(root/"data"/"accounts.json")
            mark("provision",lambda:provision(self.path,root/"data"/"accounts.json","Admin",PASSWORD))
            models=root/"models"
            models.mkdir()
            train(models/"live_synthetic_rf.joblib",models/"report.json")
            def startup():
                app=SecureWorkApplication(qt,self.path,store,root/"config",models)
                app.login_window.show()
                qt.processEvents()
                return app
            app=mark("startup",startup)
            login=app.login_window
            try:
                login.username.setText("Admin")
                login.password.setText(PASSWORD)
                mark("login_to_dashboard",login._login)
                self.identity,self.actor=app.identity_service,app.identity_session
                self.service=Administration(self.identity)
                dash=app.dashboard_window
                self.assertTrue(dash.isVisible())
                wait(lambda: not dash._network_action_busy and not dash._health_job)
                dash._show_page(3)
                session=dash.workspace_panel.session
                tool=WorkspaceApp("Fixture",sys.executable)
                session.change(tool,True)
                with patch("app.security.workspace_apps.subprocess.Popen") as spawn:
                    spawn.return_value.pid=123
                    spawn.return_value.poll.return_value=0
                    session.change(tool)
                    spawn.assert_called_once()
                dash._show_page(2)
                self.assertFalse(dash.ids_service.compatibility.live_prediction_enabled)
                self.assertFalse(dash.offline_run.isEnabled())
                self.assertIn("securework_ids.joblib", dash.offline_result.text())
                dash.offline_choice.setCurrentIndex(1)
                self.assertEqual(dash.chip_ml.text(), "Offline ML ready")
                self.assertTrue(dash.offline_run.isEnabled())
                dash.offline_run.click()
                self.assertFalse(dash.offline_run.isEnabled())
                self.assertFalse(dash.offline_choice.isEnabled())
                self.assertEqual(dash.chip_ml.text(), "Offline ML running")
                wait(lambda: dash._offline_job is None)
                self.assertIn("5,000",dash.offline_result.text())
                dash._refresh_network_snapshot()
                self.assertEqual(dash.chip_ml.text(), "Offline ML complete")
                self.assertTrue(dash.offline_run.isEnabled())
                self.assertFalse(dash.network_monitor.is_active())
                self.assertFalse(dash.ids_service.inference_enabled)
                self.assertFalse(dash.ml_analyzer.active)
                (models / "live_synthetic_rf.joblib").write_bytes(b"invalid test bytes")
                dash.offline_run.click()
                wait(lambda: dash._offline_job is None)
                self.assertEqual(dash.chip_ml.text(), "Offline ML failed")
                self.assertNotIn("5,000",dash.offline_result.text())
                self.assertTrue(Console(self.identity,self.actor).read("Audit",{"action":"ml.offline"}))
                def stop():
                    app.logout()
                    app.shutdown()
                    login.close()
                    self.assertTrue(QThreadPool.globalInstance().waitForDone(20000))
                    qt.processEvents()
                    self.assertFalse(self.identity.session_is_valid(self.actor))
                test_final_workflow.WorkflowTests.exercise_incident(
                    self,before_restore=lambda:mark("logout_shutdown",stop))
            finally:
                app.shutdown()
                login.close()
            self.assertFalse(app.network_monitor.is_active())
            elapsed=time.perf_counter()-started
            cpu=time.process_time()-cpu_start
            if os.environ.get("SW_MEASURE")=="1":
                print("milliseconds",samples,"elapsed",round(elapsed,3),"cpu_s",round(cpu,3),
                      "one_core_percent",round(cpu*100/elapsed,1),"rss_MiB",round(proc.memory_info().rss/2**20,2),
                      platform.platform(),platform.machine(),platform.processor(),psutil.cpu_count(),
                      round(psutil.virtual_memory().total/2**30,1),"GiB RAM")
