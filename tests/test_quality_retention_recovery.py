from contextlib import closing
import base64
from dataclasses import replace
from datetime import date
import hashlib
from pathlib import Path
import secrets
import shutil
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from app.identity import Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_document_retention import Policy, Revision
from app.quality_retention_review import Inventory, RetentionReviewStore, initialize_retention_review
from app.quality_retention_recovery import capture, seal, encode, decode, reconcile
from app.secret_vault import KeyRing, key_id


class Reader:
    def __init__(self):
        self.policy_versions={"DEMO-A":1,"DEMO-B":1}
    def read(self,t):
        r=Revision(t,"DEMO-D-"+"1"*32,1,"DEMO-R-"+"1"*32,"DEMO-AUTHOR",
                   "DEMO-C-"+"1"*32,date(2025,1,1),date(2025,1,2),"rejeitada",2,"clear")
        return Inventory(Policy(t,self.policy_versions[t],30,60,90),(r,),((r.record,1),),True)


class RecoveryEvidenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp=TemporaryDirectory()
        cls.addClassCleanup(cls.tmp.cleanup)
        root=Path(cls.tmp.name)
        cls.source=root/"source.sqlite"
        cls.restored=root/"cutoff.sqlite"
        mfa,cls.audit,vault,cls.key=(secrets.token_bytes(32) for _ in range(4))
        ring=KeyRing([vault])
        anchor=initialize_retention_review(cls.source,mfa,ring,key_id(vault),cls.audit)
        now=1800000000
        reader=Reader()
        store=RetentionReviewStore(cls.source,mfa,ring,cls.audit,anchor,reader=reader,clock=lambda:now)
        def account(t,name,role):
            nonlocal now
            password=secrets.token_urlsafe(32)
            e=store.provision(t,name,role,password,("auditorias-qualidade",))
            seed=base64.b32decode(e.manual_seed)
            store.activate(t,name,password,totp_at(seed,now//STEP))
            now+=STEP
            return store.login(t,name,password,totp_at(seed,now//STEP)),seed
        authors,reviewers,seeds={},{},{}
        for t in ("DEMO-A","DEMO-B"):
            store.register_tenant(t)
            authors[t],_=account(t,"DEMO-AUTHOR","analista")
            reviewers[t],seeds[t]=account(t,"DEMO-REVIEWER","gestor")
        def accept(t,req):
            nonlocal now
            store.inspect_retention(reviewers[t],req["intent"])
            now+=STEP
            store.decide_retention(reviewers[t],req["intent"],req["digest"],"accepted",True,totp_at(seeds[t],now//STEP))
        a=store.request_retention(authors["DEMO-A"])
        accept("DEMO-A",a)
        b=store.request_retention(authors["DEMO-B"])
        cls.cutoff=capture(cls.source,cls.audit,store.checkpoint)
        # A private disposable SQLite backup only; no identity backup exported.
        with closing(sqlite3.connect(cls.source)) as src, src, closing(sqlite3.connect(cls.restored)) as dst, dst:
            src.backup(dst)
        accept("DEMO-B",b)
        reader.policy_versions["DEMO-A"]=2
        c=store.request_retention(authors["DEMO-A"])
        cls.latest=capture(cls.source,cls.audit,store.checkpoint,prior=cls.cutoff.checkpoint)
        cls.evidence=seal(cls.cutoff,cls.latest,cls.key)
        cls.ids=(a["intent"],b["intent"],c["intent"])
        cls.tokens=tuple(authors.values())+tuple(reviewers.values())

    def compare(self,path=None,evidence=None,key=None,tag=None):
        return reconcile(path or self.restored,self.audit,self.key if key is None else key,
                         self.evidence if evidence is None else evidence,self.evidence.tag if tag is None else tag)

    def test_real_backup_reconciliation(self):
        before=hashlib.sha256(self.restored.read_bytes()).hexdigest()
        result=self.compare()
        self.assertEqual(before,hashlib.sha256(self.restored.read_bytes()).hexdigest())
        rows={(t,i):s for t,i,s in result["rows"]}
        a,b,c=self.ids
        self.assertEqual(rows[("DEMO-A",a)],"historical_evidence_preserved")
        self.assertEqual(rows[("DEMO-B",b)],"decision_after_cutoff_missing")
        self.assertEqual(rows[("DEMO-A",c)],"request_after_cutoff_missing")
        self.assertTrue(result["manual_review_required"])
        self.assertFalse(any(result[k] for k in ("automatic_replay","approval_reactivation","session_reactivation","disposal_authorized","production")))

    def test_persisted_evidence_roundtrip(self):
        p=Path(self.tmp.name)/"evidence.json"
        p.write_text(encode(self.evidence),encoding="ascii")
        loaded=decode(p.read_text(encoding="ascii"))
        self.assertEqual(self.compare(evidence=loaded),self.compare())
        self.assertNotIn("DEMO-AUTHOR",p.read_text())
        self.assertNotIn("DEMO-REVIEWER",p.read_text())
        for token in self.tokens:
            self.assertNotIn(token,p.read_text())

    def test_wrong_anchor_and_key(self):
        for key,tag in ((secrets.token_bytes(32),self.evidence.tag),(self.key,"0"*64),(self.audit,self.evidence.tag)):
            with self.subTest(invalid="key or tag"),self.assertRaises(Unavailable):
                self.compare(key=key,tag=tag)

    def test_latest_is_not_cutoff(self):
        with self.assertRaises(Unavailable):
            self.compare(path=self.source)
        with self.assertRaises(Unavailable):
            capture(self.restored,self.audit,self.latest.checkpoint)

    def test_wrong_prefix(self):
        with self.assertRaises(Unavailable):
            capture(self.source,self.audit,self.latest.checkpoint,prior=replace(self.cutoff.checkpoint,head="0"*64))

    def test_tampered_restored_audit(self):
        p=Path(self.tmp.name)/"tampered.sqlite"
        shutil.copyfile(self.restored,p)
        with closing(sqlite3.connect(p)) as db, db:
            db.execute("UPDATE identity_audit SET event='q34r:denied' WHERE event LIKE 'q34r:request:%'")
        with self.assertRaises(Unavailable):
            self.compare(path=p)

    def test_deleted_audit_event(self):
        p=Path(self.tmp.name)/"deleted.sqlite"
        shutil.copyfile(self.restored,p)
        with closing(sqlite3.connect(p)) as db, db:
            db.execute("DELETE FROM audit_chain_tags WHERE id=(SELECT max(id) FROM audit_chain_tags)")
        with self.assertRaises(Unavailable):
            self.compare(path=p)

    def test_forged_evidence(self):
        with self.assertRaises(Unavailable):
            self.compare(evidence=replace(self.evidence,tag="0"*64))
        changed=replace(self.latest,reviews=tuple(replace(r,digest="0"*64) if r.intent==self.ids[0] else r for r in self.latest.reviews))
        with self.assertRaises(Unavailable):
            seal(self.cutoff,changed,self.key)

    def test_retroactive_decision_denied(self):
        changed=replace(self.latest,reviews=tuple(replace(r,decision_seq=self.cutoff.checkpoint.count) if r.intent==self.ids[1] else r for r in self.latest.reviews))
        with self.assertRaises(Unavailable):
            seal(self.cutoff,changed,self.key)

    def test_parser_rejects_duplicate_and_excess(self):
        raw=encode(self.evidence)
        for bad in (raw.replace('"tag":','"tag":"0","tag":',1),"x"*(1024*1024+1),"{}"):
            with self.assertRaises(Unavailable):
                decode(bad)
