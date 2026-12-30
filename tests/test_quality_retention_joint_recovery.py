from dataclasses import replace
from datetime import date
import secrets
import unittest
from unittest.mock import patch

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_document_retention import Policy, Revision
from app.quality_retention_review import Inventory
from app.quality_retention_recovery import Snapshot, seal
from app.quality_retention_backup import Receipt
from app.quality_retention_joint_recovery import observe, inventory_fingerprint, seal_joint, verify_pair, reconcile_joint


def inventory(t):
    r=Revision(t,"DEMO-D-"+"1"*32,1,"DEMO-R-"+"1"*32,"DEMO-AUTHOR",
               "DEMO-C-"+"1"*32,date(2025,1,1),date(2025,1,2),"rejeitada",2,"clear")
    return Inventory(Policy(t,1,30,60,90),(r,),((r.record,1),),True)


class Reader:
    def __init__(self):
        self.values={t:inventory(t) for t in ("DEMO-A","DEMO-B")}
    def read(self,t):
        return self.values[t]


class JointRecoveryTests(unittest.TestCase):
    def setUp(self):
        self.audit,self.evidence_key,self.backup,self.joint_key=(secrets.token_bytes(32) for _ in range(4))
        c=Checkpoint("1"*32,1,"2"*64)
        l=Checkpoint("1"*32,2,"3"*64)
        self.evidence=seal(Snapshot(c,None,()),Snapshot(l,c,()),self.evidence_key)
        self.receipt=Receipt(1,"4"*32,c,100,"5"*64)
        self.manifest="6"*64
        self.reader=Reader()
        self.cutoff=observe(self.reader)
        a=self.reader.values["DEMO-A"]
        self.reader.values["DEMO-A"]=replace(a,policy=replace(a.policy,version=2),
                                             hold_versions=((a.revisions[0].record,3),))
        self.latest=observe(self.reader)
        self.joint=seal_joint(self.receipt,self.evidence,self.manifest,self.cutoff,self.latest,self.joint_key)

    def compare(self,reader=None,**changes):
        args=dict(root="/not-used",receipt=self.receipt,evidence=self.evidence,expected_audit_tag=self.evidence.tag,
                  joint=self.joint,expected_joint_tag=self.joint.tag,manifest_digest=self.manifest,
                  restored_reader=reader or Reader(),audit_key=self.audit,evidence_key=self.evidence_key,
                  backup_key=self.backup,joint_key=self.joint_key,writer_logins_disabled=True)
        args.update(changes)
        return reconcile_joint(**args)

    def test_joint_classification(self):
        with patch("app.quality_retention_joint_recovery.recover_bundle",return_value={"rows":(),"quarantine_removed":True}):
            r=self.compare()
        self.assertEqual(r["tenants"],(("DEMO-A",True,True,False),("DEMO-B",False,False,False)))
        self.assertFalse(any(r[k] for k in ("automatic_replay","approval_reactivation","session_reactivation","disposal_authorized","production")))

    def test_manifest_tag_and_receipt_binding(self):
        verify_pair(self.receipt,self.evidence,self.joint,self.joint.tag,self.manifest,self.joint_key)
        for changes in ({"manifest_digest":"0"*64},{"expected_joint_tag":"0"*64},
                        {"receipt":replace(self.receipt,ciphertext_sha256="0"*64)},
                        {"joint_key":secrets.token_bytes(32)}):
            with self.subTest(changes=list(changes)),self.assertRaises(Unavailable):
                self.compare(**changes)

    def test_wrong_restored_inventory(self):
        with patch("app.quality_retention_joint_recovery.recover_bundle") as decrypt:
            with self.assertRaises(Unavailable):
                self.compare(self.reader)
            decrypt.assert_not_called()

    def test_quarantine_required_and_separate_keys(self):
        for changes in ({"writer_logins_disabled":False},{"writer_logins_disabled":1},{"joint_key":self.backup}):
            with self.subTest(changes=list(changes)),self.assertRaises(Unavailable):
                self.compare(**changes)

    def test_aba_hold_and_revision_independent(self):
        before=inventory("DEMO-A")
        a=inventory_fingerprint(before,"DEMO-A")
        b=inventory_fingerprint(replace(before,hold_versions=((before.revisions[0].record,3),)),"DEMO-A")
        self.assertNotEqual(a.hold_digest,b.hold_digest)
        self.assertEqual(a.revision_digest,b.revision_digest)
        c=inventory_fingerprint(replace(before,revisions=(replace(before.revisions[0],author="DEMO-OTHER"),)),"DEMO-A")
        self.assertNotEqual(a.revision_digest,c.revision_digest)
        self.assertEqual(a.hold_digest,c.hold_digest)

    def test_incomplete_tenant_and_duplicate_holds(self):
        a=inventory("DEMO-A")
        for s in (replace(a,complete=False),inventory("DEMO-B"),replace(a,hold_versions=a.hold_versions*2)):
            with self.subTest(case="invalid"),self.assertRaises(Unavailable):
                inventory_fingerprint(s,"DEMO-A")

    def test_policy_history_regression_and_same_version_tamper(self):
        for snapshots in ((replace(self.latest[0],policy_version=0),self.latest[1]),
                          (replace(self.cutoff[0],policy_digest="0"*64),self.cutoff[1])):
            with self.subTest(case="invalid"),self.assertRaises(Unavailable):
                seal_joint(self.receipt,self.evidence,self.manifest,self.cutoff,snapshots,self.joint_key)

    def test_wrong_tenant_order(self):
        with self.assertRaises(Unavailable):
            seal_joint(self.receipt,self.evidence,self.manifest,tuple(reversed(self.cutoff)),self.latest,self.joint_key)

    def test_joint_evidence_tampering(self):
        changed=replace(self.joint,latest=self.cutoff)
        with self.assertRaises(Unavailable):
            self.compare(joint=changed)
