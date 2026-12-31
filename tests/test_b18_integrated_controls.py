"""Cross-control synthetic tests of A+C, and B's explicit admission decisions."""
import base64
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_review import initialize_quality_review
from app.secret_vault import KeyRing,key_id
from app.trusted_time_stores import TrustedQualityReviewStore
from scripts.verify_hashed_lock import run
from test_trusted_clock_integration import FixtureTime

NC="nao-conformidades"
class IntegratedTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        self.time=FixtureTime();self.time.sync()
        mfa,audit,key=(secrets.token_bytes(32) for _ in range(3))
        path=Path(t.name)/"review.sqlite";ring=KeyRing([key])
        a=initialize_quality_review(path,mfa,ring,key_id(key),audit)
        self.store=TrustedQualityReviewStore(path,mfa,ring,audit,a,trusted_clock=self.time.clock)
        self.store.register_tenant("DEMO-A")
    def account(self,user,role,modules=(NC,)):
        pw=secrets.token_urlsafe(32);e=self.store.provision("DEMO-A",user,role,pw,modules)
        seed=base64.b32decode(e.manual_seed)
        self.store.activate("DEMO-A",user,pw,totp_at(seed,self.time.seconds//STEP));self.time.step()
        return self.store.login("DEMO-A",user,pw,totp_at(seed,self.time.seconds//STEP)),seed
    def intent(self,a):
        r="DEMO-R-"+secrets.token_hex(16)
        return self.store.request_review(a,"nc-plan",r,1)["intencao_demo"],r
    def test_signed_time_and_scoped_audit_minimization(self):
        a,_=self.account("DEMO-AUTHOR","analista")
        r,seed=self.account("DEMO-REVIEWER","gestor")
        admin,_=self.account("DEMO-ADMIN","administrador")
        i,record=self.intent(a);self.time.step()
        self.store.decide_review(r,i,"accepted",True,totp_at(seed,self.time.seconds//STEP))
        self.assertNotIn(i,json.dumps(self.store.list_audit(admin)))
        scoped=self.store.review_audit(admin,NC)
        self.assertIn(i,json.dumps(scoped));self.assertNotIn(record,json.dumps(scoped))
        self.assertFalse(scoped["producao_autorizada"])
        self.assertTrue(self.store.verify_integrity())
    def test_valid_time_does_not_grant_audit_scope(self):
        a,_=self.account("DEMO-AUTHOR","analista")
        admin,_=self.account("DEMO-ADMIN","administrador",())
        i,_=self.intent(a)
        self.assertNotIn(i,json.dumps(self.store.list_audit(admin)))
        with self.assertRaises(Forbidden):self.store.review_audit(admin,NC)
    def test_signed_clock_failure_blocks_all_audit_views_before_mutation(self):
        a,_=self.account("DEMO-AUTHOR","analista")
        admin,_=self.account("DEMO-ADMIN","administrador")
        self.intent(a);before=self.store.checkpoint
        self.time.wall+=86400000
        for action in (lambda:self.store.list_audit(admin),lambda:self.store.review_audit(admin,NC),lambda:self.store.export_my_data(a)):
            with self.subTest(),self.assertRaises(Unavailable):action()
            self.assertEqual(self.store.checkpoint,before)
        self.assertTrue(self.store.verify_integrity())
    def test_signed_clock_and_self_export_minimize_identifiers(self):
        a,_=self.account("DEMO-AUTHOR","analista");i,record=self.intent(a)
        data=json.dumps(self.store.export_my_data(a))
        self.assertNotIn(i,data);self.assertNotIn(record,data)
        self.assertIn("quality_review_activity",data)
    def test_missing_runtime_lock_remains_blocked(self):
        source=Path(__file__).resolve().parents[1]
        with TemporaryDirectory() as tmp:
            root=Path(tmp);(root/"ci").mkdir()
            for relative in ("requirements.txt","ci/constraints.txt","ci/pip-bootstrap.txt"):
                (root/relative).write_bytes((source/relative).read_bytes())
            for platform in ("linux","windows"):
                path=root/"ci"/"locks"/f"{platform}-x64-py312.txt"
                with self.assertRaises(FileNotFoundError):run(root,path)

if __name__=="__main__":unittest.main(verbosity=2)
