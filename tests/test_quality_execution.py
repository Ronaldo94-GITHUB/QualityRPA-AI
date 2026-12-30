import base64
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_execution import QualityExecutionStore, initialize_quality_execution
from app.quality_review import TTL
from app.secret_vault import KeyRing, key_id


class Writer:
    def __init__(self):
        self.calls=[]
        self.results={}
        self.uncertain=False

    def apply(self,a):
        self.calls.append(a)
        result="replay" if a in self.results else "committed"
        self.results[a]=True
        if self.uncertain:
            raise RuntimeError("private fixture error")
        return result


class ExecutionTest(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        path=Path(tmp.name)/"identity.sqlite"
        anchor=initialize_quality_execution(path,mfa,ring,key_id(vault),audit)
        self.now=1800000000
        self.writer=Writer()
        self.store=QualityExecutionStore(path,mfa,ring,audit,anchor,writer=self.writer,
                                         reader=None,clock=lambda:self.now)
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

    def intent(self,code="doc-approve",version=1,decision="accepted"):
        item=self.store.request_review(self.author,code,self.record,version)["intencao_demo"]
        if decision:
            self.now+=STEP
            self.store.decide_review(self.reviewer,item,decision,True,totp_at(self.seed,self.now//STEP))
        return item

    def test_exact_binding_and_replay(self):
        item=self.intent()
        self.assertEqual(self.store.execute_document(self.reviewer,item)["resultado_sintetico"],"committed")
        self.assertEqual(self.store.execute_document(self.reviewer,item)["resultado_sintetico"],"replay")
        a,b=self.writer.calls
        self.assertEqual(a,b)
        self.assertEqual((a.tenant,a.record,a.intent,a.author,a.reviewer,a.version),
                         ("DEMO-A",self.record,item,"DEMO-AUTHOR","DEMO-REVIEWER",1))
        self.assertEqual(len(a.tag),64)
        self.assertEqual(self.store.verify_integrity(),self.store.checkpoint)

    def test_pending_no_dispatch(self):
        item=self.intent(decision=None)
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,item)
        self.assertFalse(self.writer.calls)

    def test_rejected_no_dispatch(self):
        item=self.intent(decision="rejected")
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,item)
        self.assertFalse(self.writer.calls)

    def test_unsupported_no_dispatch(self):
        item=self.intent(code="doc-reject")
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,item)
        self.assertFalse(self.writer.calls)

    def test_author_no_dispatch(self):
        item=self.intent()
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.author,item)
        self.assertFalse(self.writer.calls)

    def test_expired_no_dispatch(self):
        item=self.intent()
        self.now+=TTL
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,item)
        self.assertFalse(self.writer.calls)

    def test_requester_grant_revoked(self):
        item=self.intent()
        self.store.set_scope("DEMO-A","DEMO-AUTHOR","analista",())
        with self.assertRaises(Forbidden):
            self.store.execute_document(self.reviewer,item)
        self.assertFalse(self.writer.calls)

    def test_uncertain_commit_retried_same_binding(self):
        item=self.intent()
        self.writer.uncertain=True
        with self.assertRaises(Unavailable) as exc:
            self.store.execute_document(self.reviewer,item)
        self.assertNotIn("private fixture",str(exc.exception))
        self.writer.uncertain=False
        self.assertEqual(self.store.execute_document(self.reviewer,item)["resultado_sintetico"],"replay")
        self.assertEqual(self.writer.calls[0],self.writer.calls[1])
        self.assertEqual(len(self.writer.results),1)


if __name__=="__main__":
    unittest.main()
