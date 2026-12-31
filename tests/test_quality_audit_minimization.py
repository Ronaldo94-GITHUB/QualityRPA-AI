"""Synthetic authenticated integration tests of B18-C proposed audit views."""
import base64
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from app.identity import Denied,Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_review import QualityReviewStore,initialize_quality_review
from app.quality_target import QualityTargetStore,initialize_quality_target,TargetSnapshot
from app.secret_vault import KeyRing,key_id

NC="nao-conformidades";SGQ="auditorias-qualidade"
class Reader:
    def __init__(self): self.result=None
    def read(self,*args): return self.result

class AuditTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory();self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"audit.sqlite";self.now=1800000000
        self.master,self.audit,key=(secrets.token_bytes(32) for _ in range(3))
        self.ring=KeyRing([key]);self.active=key_id(key)
    def start(self,target=False):
        init=initialize_quality_target if target else initialize_quality_review
        a=init(self.path,self.master,self.ring,self.active,self.audit)
        args=dict(clock=lambda:self.now)
        cls=QualityTargetStore if target else QualityReviewStore
        if target: self.reader=Reader();args["reader"]=self.reader
        self.s=cls(self.path,self.master,self.ring,self.audit,a,**args)
        self.s.register_tenant("DEMO-A")
    def account(self,name,role,modules=(NC,),tenant="DEMO-A"):
        pw=secrets.token_urlsafe(32);e=self.s.provision(tenant,name,role,pw,modules)
        seed=base64.b32decode(e.manual_seed)
        self.s.activate(tenant,name,pw,totp_at(seed,self.now//STEP));self.now+=STEP
        return self.s.login(tenant,name,pw,totp_at(seed,self.now//STEP)),seed,pw
    def request(self,t,code="nc-plan"):
        record="DEMO-R-"+secrets.token_hex(16)
        i=self.s.request_review(t,code,record,1)["intencao_demo"]
        return i,record
    def approve(self,t,seed,i):
        self.now+=STEP
        return self.s.decide_review(t,i,"accepted",True,totp_at(seed,self.now//STEP))
    def events(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT event FROM identity_audit ORDER BY id").fetchall()

    def test_identity_admin_no_grant_cannot_see_review_metadata(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");admin,_,_=self.account("DEMO-ADMIN","administrador",())
        i,record=self.request(a);before=self.s.checkpoint
        raw=json.dumps(self.s.list_audit(admin))
        for x in (i,record,"q32:","nc-plan"): self.assertNotIn(x,raw)
        self.assertIn("login_succeeded",raw)
        self.assertEqual(self.s.checkpoint,before)
        self.assertTrue(any(i in x[0] for x in self.events()))
    def test_admin_with_grant_generic_view_still_minimized(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");admin,_,_=self.account("DEMO-ADMIN","administrador")
        i,_=self.request(a);self.assertNotIn(i,str(self.s.list_audit(admin)))
        self.assertIn(i,str(self.s.review_audit(admin,NC)))
    def test_admin_without_grant_denied_dedicated_view(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");admin,_,_=self.account("DEMO-ADMIN","administrador",())
        self.request(a)
        with self.assertRaises(Forbidden): self.s.review_audit(admin,NC)
        self.assertIn(("rbac:"+NC+":auditar:negado",),self.events())
    def test_auditor_with_grant_can_view_minimized_records(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");r,seed,_=self.account("DEMO-REVIEWER","gestor");au,_,_=self.account("DEMO-AUDITOR","auditor")
        i,record=self.request(a);self.approve(r,seed,i)
        report=self.s.review_audit(au,NC)
        self.assertEqual([x["estado"] for x in report["eventos"]],["accepted","pending"])
        self.assertEqual([x["intencao_demo"] for x in report["eventos"]],[i,i])
        self.assertNotIn(record,json.dumps(report))
        self.assertFalse(report["autorizacao_de_execucao"]);self.assertFalse(report["producao_autorizada"])
        self.assertIn(("rbac:"+NC+":auditar:permitido",),self.events())
        self.assertTrue(self.s.verify_integrity())
    def test_module_isolation_between_nc_and_sgq(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista",(NC,SGQ));au,_,_=self.account("DEMO-AUDITOR","auditor",(SGQ,))
        nc,_=self.request(a);sgq,_=self.request(a,"audit-approve")
        result=str(self.s.review_audit(au,SGQ))
        self.assertIn(sgq,result);self.assertNotIn(nc,result)
        with self.assertRaises(Forbidden): self.s.review_audit(au,NC)
    def test_tenant_isolation_same_username(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");i,_=self.request(a)
        self.s.register_tenant("DEMO-B");b,_,_=self.account("DEMO-AUTHOR","analista",tenant="DEMO-B")
        au,_,_=self.account("DEMO-AUDITOR","auditor",tenant="DEMO-B");j,_=self.request(b)
        report=str(self.s.review_audit(au,NC));self.assertIn(j,report);self.assertNotIn(i,report)
    def test_manager_cannot_read_audit_despite_review_permission(self):
        self.start();m,_,_=self.account("DEMO-MANAGER","gestor")
        with self.assertRaises(Forbidden): self.s.review_audit(m,NC)
    def test_analyst_cannot_read_audit_despite_author_permission(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");self.request(a)
        with self.assertRaises(Forbidden): self.s.review_audit(a,NC)
    def test_unknown_module_rejected(self):
        self.start();au,_,_=self.account("DEMO-AUDITOR","auditor",("erp",))
        with self.assertRaises(Forbidden):self.s.review_audit(au,"erp")
    def test_grant_revocation_invalidates_old_session(self):
        self.start();au,seed,pw=self.account("DEMO-AUDITOR","auditor")
        self.s.set_scope("DEMO-A","DEMO-AUDITOR","auditor",())
        with self.assertRaises(Denied): self.s.review_audit(au,NC)
        self.now+=STEP
        new=self.s.login("DEMO-A","DEMO-AUDITOR",pw,totp_at(seed,self.now//STEP))
        with self.assertRaises(Forbidden): self.s.review_audit(new,NC)
    def test_tenant_suspension_blocks_dedicated_view(self):
        self.start();au,_,_=self.account("DEMO-AUDITOR","auditor")
        self.s.transition_tenant("DEMO-A","suspended")
        with self.assertRaises(Denied): self.s.review_audit(au,NC)
    def test_export_of_author_minimizes_review_count(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista")
        i,record=self.request(a)
        report=self.s.export_my_data(a);raw=json.dumps(report)
        self.assertNotIn(i,raw);self.assertNotIn(record,raw);self.assertNotIn("nc-plan",raw)
        self.assertEqual(report["contagens_auditoria_propria_antes_exportacao"]["quality_review_activity"],1)
    def test_export_of_reviewer_minimizes_decision(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");r,seed,_=self.account("DEMO-REVIEWER","gestor")
        i,record=self.request(a);self.approve(r,seed,i)
        raw=json.dumps(self.s.export_my_data(r))
        self.assertNotIn(i,raw);self.assertNotIn(record,raw);self.assertNotIn("q32:review:",raw)
    def test_descendant_target_observation_hidden_in_identity_and_export(self):
        self.start(target=True);a,_,_=self.account("DEMO-AUTHOR","analista");r,seed,_=self.account("DEMO-REVIEWER","gestor");admin,_,_=self.account("DEMO-ADMIN","administrador",())
        i,record=self.request(a,"nc-cancel");self.approve(r,seed,i)
        self.reader.result=TargetSnapshot("DEMO-A","nc",record,1,"aberta")
        self.s.observe(r,i)
        self.assertTrue(any("q32c2:match:"+i in x[0] for x in self.events()))
        for report in (self.s.list_audit(admin),self.s.export_my_data(r)):
            raw=json.dumps(report);self.assertNotIn(i,raw);self.assertNotIn("q32c2:",raw)
    def test_unscoped_denials_not_in_operational_projection(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");au,_,_=self.account("DEMO-AUDITOR","auditor")
        i,_=self.request(a)
        with self.assertRaises(Forbidden):self.s.decide_review(a,i,"accepted",True,"000000")
        report=self.s.review_audit(au,NC)
        self.assertEqual(len(report["eventos"]),1)
        self.assertNotIn("review_denied",str(report))
    def test_tampered_internal_log_blocks_views(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");admin,_,_=self.account("DEMO-ADMIN","administrador")
        self.request(a)
        with closing(sqlite3.connect(self.path)) as db,db:
            db.execute("UPDATE identity_audit SET event='q32:review_denied' WHERE event LIKE 'q32:request:%'")
        for f in (lambda:self.s.list_audit(admin),lambda:self.s.review_audit(admin,NC),lambda:self.s.export_my_data(a)):
            with self.subTest(),self.assertRaises(Unavailable):f()
    def test_identity_view_not_starved_by_operational_events(self):
        self.start();a,_,_=self.account("DEMO-AUTHOR","analista");admin,_,_=self.account("DEMO-ADMIN","administrador")
        for _ in range(101):self.request(a)
        generic=self.s.list_audit(admin);operational=self.s.review_audit(admin,NC)
        self.assertIn("login_succeeded",str(generic));self.assertEqual(len(operational["eventos"]),100)
        self.assertEqual(len({x["intencao_demo"] for x in operational["eventos"]}),100)
if __name__=="__main__": unittest.main(verbosity=2)
