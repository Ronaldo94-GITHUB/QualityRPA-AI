from contextlib import closing
import base64
from dataclasses import replace
from datetime import date
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from app.identity import Denied, Forbidden, Limited, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_document_retention import Policy, Revision
from app.quality_retention_review import (Inventory, RetentionReviewStore, initialize_retention_review,
                                          candidate, APPROVAL_TTL, TTL)
from app.secret_vault import KeyRing, key_id


def inventory(tenant="DEMO-A"):
    r=Revision(tenant,"DEMO-D-"+"1"*32,1,"DEMO-R-"+"1"*32,"DEMO-AUTHOR",
               "DEMO-C-"+"1"*32,date(2025,1,1),date(2025,1,2),"rejeitada",2,"clear")
    return Inventory(Policy(tenant,1,30,60,90),(r,),((r.record,1),),True)


class Reader:
    def __init__(self):
        self.snapshots={t:inventory(t) for t in ("DEMO-A","DEMO-B")}
        self.calls=0

    def read(self,tenant):
        self.calls+=1
        return self.snapshots[tenant]


class RetentionReviewTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"identity.sqlite"
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        anchor=initialize_retention_review(self.path,mfa,ring,key_id(vault),audit)
        self.now=1800000000
        self.reader=Reader()
        self.store=RetentionReviewStore(self.path,mfa,ring,audit,anchor,reader=self.reader,clock=lambda:self.now)
        self.store.register_tenant("DEMO-A")
        self.author,_=self.account("DEMO-A","DEMO-AUTHOR","analista")
        self.reviewer,self.seed=self.account("DEMO-A","DEMO-REVIEWER","gestor")

    def account(self,tenant,name,role,grants=("auditorias-qualidade",)):
        password=secrets.token_urlsafe(32)
        enroll=self.store.provision(tenant,name,role,password,grants)
        seed=base64.b32decode(enroll.manual_seed)
        self.store.activate(tenant,name,password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        return self.store.login(tenant,name,password,totp_at(seed,self.now//STEP)),seed

    def request(self):
        return self.store.request_retention(self.author)

    def inspect(self,req):
        return self.store.inspect_retention(self.reviewer,req["intent"])

    def decide(self,req,decision="accepted",code=None):
        self.now+=STEP
        return self.store.decide_retention(self.reviewer,req["intent"],req["digest"],decision,True,
                                           code if code is not None else totp_at(self.seed,self.now//STEP))

    def test_authenticated_flow(self):
        req=self.request()
        self.assertEqual(self.inspect(req)["digest"],req["digest"])
        accepted=self.decide(req)
        self.assertEqual(accepted["state"],"accepted")
        seen=self.store.observe_retention(self.reviewer,req["intent"])
        self.assertEqual(seen,accepted)
        self.assertFalse(seen["disposal_authorized"] or seen["automatic_deletion"] or seen["production"])
        self.assertEqual(self.store.verify_integrity(),self.store.checkpoint)

    def test_separation_and_cross_tenant_denied(self):
        req=self.request()
        self.store.register_tenant("DEMO-B")
        other,_=self.account("DEMO-B","DEMO-REVIEWER","gestor")
        for token in (self.author,other):
            with self.subTest(token="restricted"), self.assertRaises(Forbidden):
                self.store.inspect_retention(token,req["intent"])
        with self.assertRaises(Forbidden):
            self.store.request_retention(self.reviewer)

    def test_module_scope(self):
        ungranted,_=self.account("DEMO-A","DEMO-NOGRANT","gestor",())
        req=self.request()
        with self.assertRaises(Forbidden):
            self.store.inspect_retention(ungranted,req["intent"])

    def test_inspection_and_digest_required(self):
        req=self.request()
        with self.assertRaises(Forbidden):
            self.decide(req)
        self.inspect(req)
        wrong={**req,"digest":"0"*64}
        with self.assertRaises(Forbidden):
            self.decide(wrong)
        self.assertEqual(self.decide(req)["state"],"accepted")

    def test_factor_and_explicit_confirmation(self):
        req=self.request()
        self.inspect(req)
        with self.assertRaises(Forbidden):
            self.store.decide_retention(self.reviewer,req["intent"],req["digest"],"accepted",False,"000000")
        self.now+=STEP
        good=totp_at(self.seed,self.now//STEP)
        bad=str((int(good[0])+1)%10)+good[1:]
        with self.assertRaises(Denied):
            self.store.decide_retention(self.reviewer,req["intent"],req["digest"],"accepted",True,bad)
        self.assertEqual(self.store.decide_retention(self.reviewer,req["intent"],req["digest"],"accepted",True,good)["state"],"accepted")

    def test_rejected_and_duplicate(self):
        req=self.request()
        with self.assertRaises(Forbidden):
            self.request()
        self.inspect(req)
        self.decide(req,"rejected")
        with self.assertRaises(Forbidden):
            self.store.observe_retention(self.reviewer,req["intent"])
        with self.assertRaises(Forbidden):
            self.decide(req)

    def test_snapshot_and_hold_version_changes(self):
        req=self.request()
        self.inspect(req)
        old=self.reader.snapshots["DEMO-A"]
        self.reader.snapshots["DEMO-A"]=replace(old,hold_versions=((old.revisions[0].record,3),))
        with self.assertRaises(Forbidden):
            self.decide(req)

    def test_after_approval_policy_change(self):
        req=self.request()
        self.inspect(req)
        self.decide(req)
        old=self.reader.snapshots["DEMO-A"]
        self.reader.snapshots["DEMO-A"]=replace(old,policy=replace(old.policy,version=2))
        with self.assertRaises(Forbidden):
            self.store.observe_retention(self.reviewer,req["intent"])

    def test_expiry_and_revocation(self):
        req=self.request()
        self.inspect(req)
        self.decide(req)
        self.now+=APPROVAL_TTL
        with self.assertRaises(Forbidden):
            self.store.observe_retention(self.reviewer,req["intent"])

    def test_scope_revocation(self):
        req=self.request()
        self.inspect(req)
        self.store.set_scope("DEMO-A","DEMO-AUTHOR","analista",())
        with self.assertRaises(Forbidden):
            self.decide(req)

    def test_incomplete_or_wrong_tenant(self):
        old=self.reader.snapshots["DEMO-A"]
        for s in (replace(old,complete=False),inventory("DEMO-B"),
                  replace(old,hold_versions=()),replace(old,hold_versions=((old.revisions[0].record,0),))):
            self.reader.snapshots["DEMO-A"]=s
            with self.subTest(snapshot="invalid"), self.assertRaises(Unavailable):
                self.request()

    def test_audit_tamper(self):
        req=self.request()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE identity_audit SET event=replace(event,? ,?) WHERE event LIKE 'q34r:request:%'",(req["digest"],"0"*64))
        with self.assertRaises(Unavailable):
            self.inspect(req)

    def test_candidate_hold_change_same_state(self):
        a=inventory()
        b=replace(a,hold_versions=((a.revisions[0].record,2),))
        self.assertNotEqual(candidate(a,"DEMO-A",self.now)[0],candidate(b,"DEMO-A",self.now)[0])

    def test_request_expiry(self):
        req=self.request()
        self.now+=TTL
        with self.assertRaises(Forbidden):
            self.inspect(req)

    def test_factor_rate_limit(self):
        req=self.request()
        self.inspect(req)
        self.now+=STEP
        good=totp_at(self.seed,self.now//STEP)
        bad=str((int(good[0])+1)%10)+good[1:]
        for _ in range(5):
            with self.assertRaises(Denied):
                self.store.decide_retention(self.reviewer,req["intent"],req["digest"],"accepted",True,bad)
        with self.assertRaises(Limited):
            self.store.decide_retention(self.reviewer,req["intent"],req["digest"],"accepted",True,good)

    def test_hold_version_change_after_approval(self):
        req=self.request()
        self.inspect(req)
        self.decide(req)
        old=self.reader.snapshots["DEMO-A"]
        self.reader.snapshots["DEMO-A"]=replace(old,hold_versions=((old.revisions[0].record,3),))
        with self.assertRaises(Forbidden):
            self.store.observe_retention(self.reviewer,req["intent"])

    def test_no_eligible_candidate(self):
        old=self.reader.snapshots["DEMO-A"]
        self.reader.snapshots["DEMO-A"]=replace(old,revisions=(replace(old.revisions[0],hold="active"),))
        with self.assertRaises(Forbidden):
            self.request()
