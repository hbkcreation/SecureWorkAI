"""Run with the application root as current directory. No production identity or capture."""
import os
import secrets
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

source=Path.cwd()
if not (source/"app/main.py").is_file():
    raise SystemExit("Start in the extracted source root.")
sys.path.insert(0,str(source))
check=sys.argv[1:]==["--check"]
if check:
    os.environ["QT_QPA_PLATFORM"]="offscreen"
for k in tuple(os.environ):
    if k.startswith("SECUREWORK_"):
        os.environ.pop(k)
from app.main import QApplication,SecureWorkApplication,NetworkMonitor,USBAdapterChecker,SystemProxy,theme
from app.database.setup import provision
from app.database.console import Console
from app.database.administration import Administration
from app.security.auth import LocalAccountStore
from app.security.identity import IdentityService
from app.security.rule_ids import RuleBasedIDS
from app.security.network_monitor import PacketRecord
from app.security.device_management import NetworkMetadataStore
from app.ml.live_synthetic import train
from PySide6.QtCore import QThreadPool
sys.path.insert(0,str(source/"tests"))
from test_device_management import flow


def run():
    qt=QApplication.instance() or QApplication([])
    theme.apply("light",save=False)
    with tempfile.TemporaryDirectory(prefix="sw-class-") as tmp:
        root=Path(tmp)
        db=root/"lab.db"
        accounts=root/"accounts.json"
        secret=secrets.token_urlsafe(18)
        provision(db,accounts,"Lab.Admin",secret)
        identity=IdentityService(db)
        actor=identity.login("Lab.Admin",secret).session
        c=Console(identity,actor)
        person=identity.create_user(actor,"Lab.Reviewer",secrets.token_urlsafe(18))
        identity.assign_role(actor,person.user_id,"security_analyst")
        key=c.devices.register_device(actor,{"windows_pnp":"LAB-ONE"},classification="network_adapter")
        c.devices.evaluate_device(actor,key)
        store=NetworkMetadataStore(db,identity)
        store.start_session(actor,"Classroom simulation",device_id=key)
        assert store.enqueue_flow(flow())
        store.stop_session(actor,packet_count=2,flow_count=1)
        rules=RuleBasedIDS(scan_ports=2)
        rules.start()
        for port in (80,443):
            rules.process_packet(PacketRecord(time.time(),"192.0.2.1","198.51.100.4","TCP",5000,port,64))
        alert=rules.alerts[0]
        c.ops.create_rule_alert(alert.rule,alert.severity,"Classroom observation",alert.detail,
                                alert.source_ip,alert.target_ip,alert.timestamp)
        assert len(c.read("Flows"))==len(c.read("Alerts"))==1
        Administration(identity).backup(actor)
        identity.logout(actor)
        models=root/"models"
        models.mkdir()
        train(models/"live_synthetic_rf.joblib",models/"lab.json")
        with patch.object(NetworkMonitor,"discover_interfaces",return_value=[]), \
             patch.object(USBAdapterChecker,"_enumerate_windows_adapters",return_value=[]), \
             patch.object(SystemProxy,"enable",side_effect=PermissionError), \
             patch.object(SystemProxy,"restore"),patch("smtplib.SMTP",side_effect=PermissionError), \
             patch("smtplib.SMTP_SSL",side_effect=PermissionError), \
             patch("app.ui.workspace_window.discover_installed_apps",return_value=[]):
            app=SecureWorkApplication(qt,db,LocalAccountStore(accounts),root/"config",models)
            login=app.login_window
            try:
                login.show()
                login.username.setText("Lab.Admin")
                login.password.setText(secret)
                if check:
                    login._login()
                    dash=app.dashboard_window
                    assert dash and dash.isVisible()
                    end=time.monotonic()+45
                    while dash._health_job or dash._network_action_busy:
                        qt.processEvents()
                        if time.monotonic()>end:
                            raise TimeoutError()
                    assert "Active alerts 1" in dash.health_summary.text()
                    dash.offline_choice.setCurrentIndex(1)
                    assert dash.offline_run.isEnabled()
                    dash.offline_run.click()
                    while dash._offline_job:
                        qt.processEvents()
                        if time.monotonic() > end:
                            raise TimeoutError("Offline evaluation timed out")
                    result = dash.offline_result.text()
                    assert "5,000 test rows" in result and "Live ML disabled" in result, result
                    print("Verified disposable lab, role, adapter, flow, alert, backup, sign-in and offline prediction")
                else:
                    qt.exec()
            finally:
                app.shutdown()
                login.close()
                QThreadPool.globalInstance().waitForDone(30000)


if __name__=="__main__":
    run()
