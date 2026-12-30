import base64
from dataclasses import replace
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Denied, Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_document_proof import DocumentSigner, DocumentProofStore, initialize_document_proof
from app.quality_review import TTL
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing, key_id


class DocumentProofTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        path=Path(tmp.name)/"identity.sqlite"
        anchor=initialize_document_proof(path,mfa,ring,key_id(vault),audit)
        self.keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
        self.signer=DocumentSigner(self.keys)
        self.now=1800000000
        self.store=DocumentProofStore(path,mfa,ring,audit,anchor,signer=self.signer,clock=lambda:self.now)
        self.store.register_tenant("DEMO-A")
        self.author,_=self.account("DEMO-A","DEMO-AUTHOR","analista")
        self.reviewer,self.seed=self.account("DEMO-A","DEMO-REVIEWER","gestor")
        self.record="DEMO-R-"+secrets.token_hex(16)

    def account(self,tenant,name,role):
        password=secrets.token_urlsafe(32)
        enrol=self.store.provision(tenant,name,role,password,("auditorias-qualidade","nao-conformidades"))
        seed=base64.b32decode(enrol.manual_seed)
        self.store.activate(tenant,name,password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        return self.store.login(tenant,name,password,totp_at(seed,self.now//STEP)),seed

    def intent(self,code="doc-approve",version=1,decision="accepted"):
        item=self.store.request_review(self.author,code,self.record,version)["intencao_demo"]
        if decision:
            self.now+=STEP
            self.store.decide_review(self.reviewer,item,decision,True,totp_at(self.seed,self.now//STEP))
        return item

    def signed(self):
        return self.store.prepare_document(self.reviewer,self.intent())

    def test_three_operations_bind_authenticated_review(self):
        for code,version in (("doc-approve",1),("doc-reject",1),("doc-obsolete",2)):
            item=self.intent(code,version)
            proof=self.store.prepare_document(self.reviewer,item)
            r=proof.review
            self.assertEqual((r.tenant,r.record,r.operation,r.expected_version,r.intent,r.requester,r.reviewer),
                             ("DEMO-A",self.record,code,version,item,"DEMO-AUTHOR","DEMO-REVIEWER"))
            self.assertTrue(self.signer.verify(proof,self.now))
            self.assertEqual(proof.expires,self.now+20)
        self.assertEqual(self.store.verify_integrity(),self.store.checkpoint)

    def test_pending_rejected_and_other_operations_denied(self):
        for code,version,state in (("doc-approve",1,None),("doc-reject",1,"rejected"),
                                   ("doc-obsolete",1,"accepted"),("nc-plan",1,"accepted")):
            item=self.intent(code,version,state)
            with self.assertRaises(Forbidden):
                self.store.prepare_document(self.reviewer,item)

    def test_wrong_fresh_factor_cannot_create_proof(self):
        item=self.intent(decision=None)
        self.now+=STEP
        valid=totp_at(self.seed,self.now//STEP)
        invalid=str((int(valid[0])+1)%10)+valid[1:]
        with self.assertRaises(Denied):
            self.store.decide_review(self.reviewer,item,"accepted",True,invalid)
        with self.assertRaises(Forbidden):
            self.store.prepare_document(self.reviewer,item)
        self.store.decide_review(self.reviewer,item,"accepted",True,valid)
        self.assertTrue(self.signer.verify(self.store.prepare_document(self.reviewer,item),self.now))

    def test_author_and_cross_tenant_denied(self):
        item=self.intent()
        self.store.register_tenant("DEMO-B")
        other,_=self.account("DEMO-B","DEMO-REVIEWER","gestor")
        for token in (self.author,other):
            with self.assertRaises(Forbidden):
                self.store.prepare_document(token,item)

    def test_expiry_bounded_by_review(self):
        created=self.now
        item=self.intent()
        self.now=created+TTL-5
        proof=self.store.prepare_document(self.reviewer,item)
        self.assertEqual(proof.expires,created+TTL)
        self.assertFalse(self.signer.verify(proof,created+TTL))
        self.now=created+TTL
        with self.assertRaises(Forbidden):
            self.store.prepare_document(self.reviewer,item)

    def test_grant_revocation_denies_new_candidate(self):
        item=self.intent()
        self.store.set_scope("DEMO-A","DEMO-AUTHOR","analista",())
        with self.assertRaises(Forbidden):
            self.store.prepare_document(self.reviewer,item)

    def test_every_binding_mutation_invalidates_signature(self):
        proof=self.signed()
        r=proof.review
        for edited in (
            replace(r,tenant="DEMO-B"),replace(r,record="DEMO-R-"+"1"*32),
            replace(r,operation="doc-reject"),replace(r,expected_version=True),
            replace(r,intent="2"*32),replace(r,instance="3"*32),
            replace(r,acceptance_tag="4"*64),replace(r,requester="DEMO-OTHER"),
            replace(r,reviewer="DEMO-OTHER"),replace(r,human_decision="rejected")):
            with self.subTest(field=edited.operation):
                self.assertFalse(self.signer.verify(replace(proof,review=edited),self.now))
        for amended in (replace(proof,mac="0"*64),replace(proof,key_version=True),
                        replace(proof,expires=proof.expires-1),replace(proof,issued=proof.issued-1)):
            self.assertFalse(self.signer.verify(amended,self.now))
        self.assertFalse(self.signer.verify(proof,self.now-1))
        self.assertFalse(self.signer.verify(proof,proof.expires))

    def test_untrusted_issuer_response_fails_closed(self):
        item=self.intent()
        real=self.signer.issue
        def malformed(r,now,deadline):
            return replace(real(r,now,deadline),review=replace(r,record="DEMO-R-"+"9"*32))
        with patch.object(self.signer,"issue",side_effect=malformed):
            with self.assertRaises(Unavailable):
                self.store.prepare_document(self.reviewer,item)
        self.assertTrue(self.signer.verify(self.store.prepare_document(self.reviewer,item),self.now))

    def test_issuer_delay_expires_candidate(self):
        item=self.intent()
        real=self.signer.issue
        def late(r,now,deadline):
            p=real(r,now,deadline)
            self.now+=20
            return p
        with patch.object(self.signer,"issue",side_effect=late):
            with self.assertRaises(Unavailable):
                self.store.prepare_document(self.reviewer,item)

    def test_active_key_snapshot_and_redaction(self):
        proof=self.signed()
        rotated=DocumentSigner({**self.keys,"DEMO-A":KeyVersion(2,secrets.token_bytes(32))})
        self.assertFalse(rotated.verify(proof,self.now))
        self.assertTrue(self.signer.verify(proof,self.now))
        self.assertNotIn(proof.mac,repr(proof))
        self.assertNotIn(proof.review.acceptance_tag,repr(proof))
        with self.assertRaises(Unavailable):
            DocumentSigner({**self.keys,"DEMO-A":self.keys["DEMO-B"]})


if __name__=="__main__":
    unittest.main()
