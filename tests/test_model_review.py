from unittest.mock import patch
from test_administration import AdminFixture, PASSWORD
from app.ml.review import authorized_evaluation
from app.ml.trusted import load_owned
from app.ml.live_synthetic import train
from app.security.identity import AuthorizationError
from app.database.console import Console


class ReviewTests(AdminFixture):
    def test_untrusted_bytes_never_deserialized(self):
        path = self.root/"unknown.joblib"
        path.write_bytes(b"not a reviewed artifact")
        with patch("joblib.load") as loader, self.assertRaises(ValueError):
            load_owned(path)
        loader.assert_not_called()

    def test_evaluation_logged_and_permission_checked(self):
        path = self.root/"fixture.joblib"
        train(path,self.root/"fixture.json")
        result = authorized_evaluation(self.identity,self.actor,path,self.root,True)
        self.assertEqual(sum(map(sum,result["matrix"])),5000)
        self.assertEqual(result["features"],12)
        self.assertTrue(Console(self.identity,self.actor).read("Audit",{"action":"ml.offline"}))
        self.identity.create_user(self.actor,"Viewer",PASSWORD)
        viewer = self.identity.login("Viewer",PASSWORD).session
        with self.assertRaises(AuthorizationError):
            authorized_evaluation(self.identity,viewer,path,self.root,True)
        path.write_bytes(b"mutated")
        with self.assertRaises(ValueError):
            load_owned(path,"live_synthetic_rf.joblib")
