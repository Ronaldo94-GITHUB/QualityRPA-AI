import base64
from dataclasses import replace
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_review import TTL
from app.quality_reconciliation import Receipt, ReconciliationStore, initialize_reconciliation
from app.secret_vault import KeyRing,key_id


class FakeDatabase:
    def __init__(self):
        self.rows={}
        self.mode=None
        self.writes=0
        self.reads=0

    def apply(self,a):
        self.writes+=1
        if self.mode=="before":
            raise RuntimeError("private connection detail")
        self.rows[(a.tenant,a.intent)]=Receipt(a,2,"vigente")
        if self.mode=="after":
            raise RuntimeError("private connection detail")
        return "committed"

    def read_receipt(self,tenant,intent):
        self.reads+=1
        if self.mode=="unavailable":
            raise RuntimeError("private connection detail")
        return self.rows.get((tenant,intent))


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        path=Path(tmp.name)/"identity.sqlite"
        anchor=initialize_reconciliation(path,mfa,ring,key_id(vault),audit)
        self.now=1800000000
        self.db=FakeDatabase()
        self.store=ReconciliationStore(path,mfa,ring,audit,anchor,reader=None,writer=self.db,
                                       receipt_reader=self.db,clock=lambda:self.now)
        self.store.register_tenant("DEMO-A")
        self.author,_=self.account("DEMO-A","DEMO-AUTHOR","analista")
        self.reviewer,self.seed=self.account("DEMO-A","DEMO-REVIEWER","gestor")
        self.record="DEMO-R-"+secrets.token_hex(16)

    def account(self,tenant,name,role):
        password=secrets.token_urlsafe(32)
        e=self.store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(e.manual_seed)
        self.store.activate(tenant,name,password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        return self.store.login(tenant,name,password,totp_at(seed,self.now//STEP)),seed

    def intent(self,decision="accepted"):
        item=self.store.request_review(self.author,"doc-approve",self.record,1)["intencao_demo"]
        if decision:
            self.now+=STEP
            self.store.decide_review(self.reviewer,item,decision,True,totp_at(self.seed,self.now//STEP))
        return item

    def test_missing_not_rollback(self):
        i=self.intent()
        self.db.mode="before"
        with self.assertRaises(Unavailable):
            self.store.execute_document(self.reviewer,i)
        result=self.store.reconcile_document(self.reviewer,i)
        self.assertEqual(result["reconciliacao_sintetica"],"not_observed")
        self.assertFalse(result["rollback_confirmado"])
        self.assertFalse(result["nova_execucao"])
        self.assertEqual(self.db.writes,1)

    def test_uncertain_commit_confirmed_after_expiry(self):
        i=self.intent()
        self.db.mode="after"
        with self.assertRaises(Unavailable):
            self.store.execute_document(self.reviewer,i)
        self.now+=TTL
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,i)
        self.assertEqual(self.store.reconcile_document(self.reviewer,i)["reconciliacao_sintetica"],"confirmed")
        self.assertEqual(self.db.writes,1)
        self.assertEqual(self.store.verify_integrity(),self.store.checkpoint)

    def test_missing_after_confirmed_unavailable(self):
        i=self.intent()
        self.store.execute_document(self.reviewer,i)
        self.db.rows.clear()
        with self.assertRaises(Unavailable):
            self.store.reconcile_document(self.reviewer,i)

    def test_receipt_binding_mismatch_unavailable(self):
        i=self.intent()
        self.store.execute_document(self.reviewer,i)
        key=("DEMO-A",i)
        r=self.db.rows[key]
        for candidate in (replace(r,approval=replace(r.approval,tag=secrets.token_hex(32))),
                          replace(r,approval=replace(r.approval,tenant="DEMO-B")),
                          replace(r,to_version=True),replace(r,state="rascunho"),{}):
            self.db.rows[key]=candidate
            with self.assertRaises(Unavailable):
                self.store.reconcile_document(self.reviewer,i)

    def test_author_denied_no_lookup(self):
        i=self.intent()
        with self.assertRaises(Forbidden):
            self.store.reconcile_document(self.author,i)
        self.assertEqual(self.db.reads,0)

    def test_rejected_denied_no_lookup(self):
        i=self.intent("rejected")
        with self.assertRaises(Forbidden):
            self.store.reconcile_document(self.reviewer,i)
        self.assertEqual(self.db.reads,0)

    def test_revoked_requester_denied_no_lookup(self):
        i=self.intent()
        self.store.set_scope("DEMO-A","DEMO-AUTHOR","analista",())
        with self.assertRaises(Forbidden):
            self.store.reconcile_document(self.reviewer,i)
        self.assertEqual(self.db.reads,0)

    def test_reader_error_redacted(self):
        i=self.intent()
        self.db.mode="unavailable"
        with self.assertRaises(Unavailable) as exc:
            self.store.reconcile_document(self.reviewer,i)
        self.assertNotIn("private connection detail",str(exc.exception))


if __name__=="__main__":
    unittest.main()
