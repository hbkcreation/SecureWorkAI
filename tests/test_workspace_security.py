import sys
from unittest.mock import patch
from test_administration import AdminFixture,PASSWORD
from app.security.workspace_apps import WorkspaceApp, WorkspaceSession, resolve, save_workspace_apps
from app.database.console import Console


class WorkspaceSecurity(AdminFixture):
    def test_authorization_replacement_and_detach(self):
        cfg = self.root/"workspace.json"
        item = WorkspaceApp("Python",sys.executable)
        admin = WorkspaceSession(self.identity,self.actor,cfg)
        self.identity.create_user(self.actor,"Operator",PASSWORD)
        user = self.identity.login("Operator",PASSWORD).session
        session = WorkspaceSession(self.identity,user,cfg)
        save_workspace_apps([item],cfg)
        with self.assertRaises(PermissionError):
            session.change(item)
        with self.assertRaises(PermissionError):
            session.change(item,True)
        admin.change(item,True)
        with patch("app.security.workspace_apps.subprocess.Popen") as spawn:
            spawn.return_value.pid=42
            spawn.return_value.poll.return_value=None
            session.change(item)
            self.assertFalse(spawn.call_args.kwargs["shell"])
            self.assertEqual(spawn.call_args.args[0],[sys.executable])
            session.close()
            self.assertFalse(session.processes)
            spawn.return_value.terminate.assert_not_called()
            with self.assertRaises(PermissionError):
                session.change(item)
        self.assertTrue(Console(self.identity,self.actor).read("Audit",{"action":"workspace.rejected"}))
        changed = self.root/"sample.exe"
        changed.write_bytes(b"MZ-test")
        other = WorkspaceApp("Test",str(changed))
        admin.change(other,True)
        changed.write_bytes(b"MZ-other")
        with self.assertRaises(PermissionError):
            admin.change(other)
        self.identity.logout(self.actor)
        with self.assertRaises(PermissionError):
            admin.change(item)

    def test_unsafe_and_missing_paths(self):
        for path in ("missing.exe", "cmd", str(self.root/"x.cmd"),sys.executable+" /c",
                     str(self.root/".."/"x.exe"),r"\\server\share\app.exe"):
            self.assertIsNone(resolve(WorkspaceApp("Unsafe",path)))

    def test_adapter_trust_and_removal(self):
        devices = Console(self.identity,self.actor).devices
        with self.assertRaises(PermissionError):
            devices.authorize_capture(self.actor,"fixture")
        key = devices.register_device(self.actor,{"windows_pnp":"fixture"},classification="network_adapter")
        with self.assertRaises(PermissionError):
            devices.authorize_capture(self.actor,"fixture")
        devices.set_device_status(self.actor,key,trust_status="trusted",restriction_status="unrestricted")
        self.assertEqual(devices.authorize_capture(self.actor,"fixture"),key)
        devices.set_connection(self.actor,key,False)
        with self.assertRaises(PermissionError):
            devices.authorize_capture(self.actor,"fixture")
