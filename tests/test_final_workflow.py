from dataclasses import replace
from pathlib import Path
import sqlite3
import tempfile
import time
import unittest
from unittest.mock import Mock
from app.database import manager as m
from app.database.console import Console
from app.database.recovery import restore
from app.security.alert_email import EmailConfig, EmailNotifier
from app.security.detection_writer import DetectionWriter
from app.security.device_management import NetworkMetadataStore
from app.security.identity import AuthorizationError
from app.security.network_monitor import PacketRecord
from app.security.rule_ids import RuleBasedIDS
from test_administration import AdminFixture, PASSWORD
from test_device_management import flow
from test_event_store import make_event


class UpgradeTests(unittest.TestCase):
    def test_all_versions(self):
        for version in range(6):
            with self.subTest(version=version), tempfile.TemporaryDirectory() as tmp:
                path = Path(tmp)/"sample.db"
                with m.database_connection(path) as db, db:
                    for migration in [m._apply_v1,m._apply_v2,m._apply_v3,m._apply_v4,m._apply_v5][:max(1,version)]:
                        migration(db)
                    if not version:
                        db.execute("DROP TABLE db_migration_history")
                        db.execute("DROP TABLE db_audit")
                        db.execute("PRAGMA user_version=0")
                    db.execute("""INSERT INTO security_events(id,timestamp,severity,prediction,source_ip,destination_ip,
                        protocol,flow_duration,packet_count,byte_count,flow_id,message)
                        VALUES(72,'2020-01-01','low','fixture','192.0.2.1','192.0.2.2','TCP',1,2,100,'sample','kept')""")
                for _ in range(2):
                    self.assertEqual(m.initialize_database(path),5)
                with m.database_connection(path) as db:
                    self.assertEqual(db.execute("SELECT id,message FROM security_events").fetchone(),(72,"kept"))
                    self.assertFalse(db.execute("pragma foreign_key_check").fetchall())
                    self.assertEqual(db.execute("pragma integrity_check").fetchone(),("ok",))
                    self.assertEqual(db.execute("SELECT version FROM db_migration_history ORDER BY version").fetchall(),
                                     [(i,) for i in range(1,6)])
                from app.security.event_store import SecurityEventStore
                copies = m.DatabaseManager(SecurityEventStore(path)).list_backups()
                self.assertEqual(len(copies),int(version<5))
                self.assertTrue(all(b.protected and b.verified for b in copies))


class WorkflowTests(AdminFixture):
    def test_identity_binding_and_restricted_assignment(self):
        member = self.identity.create_user(self.actor,"Member",PASSWORD)
        forged = replace(self.actor,user_id=member.user_id)
        self.assertFalse(self.identity.has_permission(forged,"database.maintenance"))
        c = Console(self.identity,self.actor)
        with self.assertRaises(ValueError):
            c.ops.assign_alert(self.actor,1,member.user_id)
        self.assertFalse(c.read("Audit",{"action":"' OR 1=1 --"}))

    def test_administration_workflow(self):
        self.exercise_incident()

    def exercise_incident(self, before_restore=None):
        i,a,s = self.identity,self.actor,self.service
        u = i.create_user(a,"Reviewer",PASSWORD)
        i.assign_role(a,u.user_id,"security_analyst")
        c = Console(i,a)
        user = i.login("Reviewer",PASSWORD).session
        sid = c.read("Sessions",{"username":"Reviewer"})[0]["session_id"]
        c.revoke(sid,PASSWORD)
        self.assertFalse(i.session_is_valid(user))
        actor = i.login("Reviewer",PASSWORD).session
        device = c.devices.register_device(actor,{"windows_pnp":"TEST-123"},classification="network_adapter")
        self.assertTrue(c.devices.evaluate_device(actor,device))
        network = NetworkMetadataStore(self.path,i)
        session = network.start_session(actor,"fixture",device_id=device)
        self.assertTrue(network.enqueue_flow(flow()))
        network.stop_session(actor,packet_count=2,flow_count=1)
        self.assertEqual(len(c.read("Flows",{"monitoring_session_id":session,"port":"443","protocol":"TCP"})),1)
        sender = Mock()
        notifier = EmailNotifier(lambda: EmailConfig("test@example.invalid","example.invalid"),
                                 sender=sender,on_delivery=c.ops.record_rule_email_delivery)
        writer = DetectionWriter(c.ops,notifier)
        ids = RuleBasedIDS(scan_ports=2)
        ids.on_alert = writer.submit
        ids.start()
        for port in (80,443):
            ids.process_packet(PacketRecord(time.time(),"192.0.2.1","198.51.100.4","TCP",5000,port,64))
        writer.close()
        notifier.close()
        sender.assert_called_once()
        alert = c.read("Alerts")[0]
        self.assertEqual(alert["source_ip"],"192.0.2.1")
        self.assertEqual(c.read("Notifications")[0]["delivery_status"],"accepted")
        key = alert["alert_id"]
        c.ops.assign_alert(a,key,u.user_id)
        c.ops.transition_alert(actor,key,"acknowledged")
        c.ops.transition_alert(actor,key,"investigation")
        c.ops.add_note(actor,key,"Checked fixture")
        c.ops.transition_alert(actor,key,"resolved","Synthetic incident closed")
        self.assertTrue(c.ops.search_audit(a,action="alert.assign"))
        s.manager.store.save_event(make_event("retained-on-copy","2000-01-01T00:00:00+00:00"))
        copy = s.backup(a)
        self.assertTrue(s.verify(a,copy.backup_id).verified)
        s.configure(a,{"security_events":30})
        plan = s.preview(a)
        s.apply(a,plan,confirm=True,password=PASSWORD)
        self.assertEqual(s.manager.health()["events"],0)
        if before_restore:
            before_restore()
            a = i.login("Admin",PASSWORD).session
        restore(i,a,copy.backup_id,PASSWORD,"RESTORE")
        self.assertEqual(s.manager.health(),{"events":1,"integrity":"ok"})
        self.assertFalse(i.session_is_valid(actor))
        a = i.login("Admin",PASSWORD).session
        self.assertEqual(c.ops.list_alerts(a)[0]["status"],"resolved")
        self.assertTrue(i.logout(a))
