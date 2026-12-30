import base64
from dataclasses import replace
from datetime import date
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_document_lifecycle import RULES
from app.quality_document_proof import DocumentSigner
from app.quality_document_reconciliation import (DocumentReconciliationStore,FamilyReceipt,
    initialize_document_reconciliation,receipt_digest)
from app.quality_review import TTL
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing,key_id


class Reader:
    def __init__(self):
        self.items={}
        self.calls=[]
        self.fail=False

    def read_receipt(self,tenant,intent):
        self.calls.append((tenant,intent))
        if self.fail:
            raise RuntimeError("private storage information")
        return self.items.get((tenant,intent))


class ReconciliationTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        path=Path(tmp.name)/"identity.sqlite"
        anchor=initialize_document_reconciliation(path,mfa,ring,key_id(vault),audit)
        self.signer=DocumentSigner({t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")})
        self.now=1800000000
        self.reader=Reader()
        self.reopen=lambda checkpoint: DocumentReconciliationStore(path,mfa,ring,audit,checkpoint,
            signer=self.signer,receipt_reader=self.reader,clock=lambda:self.now)
        self.store=self.reopen(anchor)
        self.store.register_tenant("DEMO-A")
        self.author,_=self.account("DEMO-A","DEMO-AUTHOR","analista")
        self.reviewer,self.seed=self.account("DEMO-A","DEMO-REVIEWER","gestor")

    def account(self,tenant,name,role):
        password=secrets.token_urlsafe(32)
        e=self.store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(e.manual_seed)
        self.store.activate(tenant,name,password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        return self.store.login(tenant,name,password,totp_at(seed,self.now//STEP)),seed

    def intent(self,code="doc-approve",decision="accepted",prepare=True):
        record="DEMO-R-"+secrets.token_hex(16)
        item=self.store.request_review(self.author,code,record,RULES[code][1])["intencao_demo"]
        if decision:
            self.now+=STEP
            self.store.decide_review(self.reviewer,item,decision,True,totp_at(self.seed,self.now//STEP))
        proof=self.store.prepare_document(self.reviewer,item) if prepare else None
        return item,proof

    def receipt(self,proof,**kwargs):
        r=proof.review
        data=dict(review=r,family="DEMO-D-"+"3"*32,revision=2,to_state=RULES[r.operation][2],
                  to_version=RULES[r.operation][3],replaced_record=None,decision_date=date(2027,1,15),
                  key_version=proof.key_version,payload_digest="4"*64)
        data.update(kwargs)
        return FamilyReceipt(**data)

    def observe(self,item):
        return self.store.reconcile_document(self.reviewer,item)

    def test_lost_before_and_after_commit(self):
        item,p=self.intent()
        with patch.object(self.signer,"issue",side_effect=AssertionError("no redispatch")) as issue:
            first=self.observe(item)
            self.assertEqual(first["reconciliacao_sintetica"],"not_observed")
            self.assertFalse(first["rollback_confirmado"])
            self.reader.items[("DEMO-A",item)]=self.receipt(p)
            second=self.observe(item)
            self.assertEqual(second["reconciliacao_sintetica"],"confirmed")
            self.assertFalse(second["nova_execucao"])
            issue.assert_not_called()
        self.assertEqual(self.store.verify_integrity(),self.store.checkpoint)

    def test_all_commands_receipt_match(self):
        for code in RULES:
            item,p=self.intent(code)
            self.reader.items[("DEMO-A",item)]=self.receipt(p)
            self.assertEqual(self.observe(item)["reconciliacao_sintetica"],"confirmed")

    def test_missing_after_confirmation_fails_even_after_reopen(self):
        item,p=self.intent()
        key=("DEMO-A",item)
        self.reader.items[key]=self.receipt(p)
        self.observe(item)
        self.store=self.reopen(self.store.checkpoint)
        del self.reader.items[key]
        with self.assertRaises(Unavailable):
            self.observe(item)

    def test_receipt_mutation_after_confirmation_fails(self):
        item,p=self.intent()
        key=("DEMO-A",item)
        original=self.receipt(p)
        self.reader.items[key]=original
        self.observe(item)
        self.reader.items[key]=replace(original,family="DEMO-D-"+"5"*32)
        with self.assertRaises(Unavailable):
            self.observe(item)

    def test_first_observation_invalid_binding(self):
        item,p=self.intent()
        key=("DEMO-A",item)
        for receipt in (self.receipt(p,to_version=True),self.receipt(p,to_state="obsoleta"),
                        self.receipt(p,review=replace(p.review,tenant="DEMO-B")),
                        self.receipt(p,replaced_record=p.review.record),
                        self.receipt(p,key_version=True)):
            self.reader.items[key]=receipt
            with self.assertRaises(Unavailable):
                self.observe(item)

    def test_expired_execution_still_allows_historical_read(self):
        item,p=self.intent()
        self.reader.items[("DEMO-A",item)]=self.receipt(p)
        self.now+=TTL
        with self.assertRaises(Forbidden):
            self.store.prepare_document(self.reviewer,item)
        self.assertEqual(self.observe(item)["reconciliacao_sintetica"],"confirmed")

    def test_unauthorized_no_query(self):
        item,_=self.intent()
        other,_=self.intent(prepare=False)
        rejected,_=self.intent(decision="rejected",prepare=False)
        self.store.register_tenant("DEMO-B")
        outsider,_=self.account("DEMO-B","DEMO-REVIEWER","gestor")
        for token,i in ((self.author,item),(outsider,item),(self.reviewer,other),(self.reviewer,rejected)):
            with self.assertRaises(Forbidden):
                self.store.reconcile_document(token,i)
        self.assertFalse(self.reader.calls)

    def test_revocation_no_query(self):
        item,_=self.intent()
        self.store.set_scope("DEMO-A","DEMO-AUTHOR","analista",())
        with self.assertRaises(Forbidden):
            self.observe(item)
        self.assertFalse(self.reader.calls)

    def test_unavailable_redacted(self):
        item,_=self.intent()
        self.reader.fail=True
        with self.assertRaises(Unavailable) as exc:
            self.observe(item)
        self.assertNotIn("private storage",str(exc.exception))

    def test_replacement_and_digest_validation(self):
        _,p=self.intent()
        good=self.receipt(p,replaced_record="DEMO-R-"+"9"*32)
        self.assertEqual(len(receipt_digest(good,p.review)),64)
        with self.assertRaises(Unavailable):
            receipt_digest(replace(good,revision=1),p.review)


if __name__=="__main__":
    unittest.main()
