from dataclasses import replace
import secrets
import unittest

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_document_recovery_plan import Observation,KeyState,Snapshot,seal,compare


class RecoveryPlanTests(unittest.TestCase):
    def setUp(self):
        self.key=secrets.token_bytes(32)
        self.old=Snapshot(Checkpoint("1"*32,10,"2"*64),
            (Observation("DEMO-A","3"*32,"4"*64),Observation("DEMO-A","5"*32,None),
             Observation("DEMO-B","3"*32,"6"*64),Observation("DEMO-B","5"*32,None)),
            (KeyState("DEMO-A",1,"active"),KeyState("DEMO-B",1,"revoked")))
        self.new=Snapshot(Checkpoint("1"*32,15,"7"*64),
            (self.old.receipts[0],replace(self.old.receipts[1],digest="8"*64),
             self.old.receipts[2],self.old.receipts[3]),
            (KeyState("DEMO-A",1,"retired"),KeyState("DEMO-A",2,"revoked"),KeyState("DEMO-B",1,"revoked")))
        self.evidence=seal(self.old,self.new,self.key)
        self.keys=(KeyState("DEMO-A",1,"revoked"),KeyState("DEMO-B",1,"revoked"))

    def plan(self,receipts=None,keys=None,enabled=False):
        return compare(self.evidence,self.key,self.evidence.tag,
            self.old.receipts if receipts is None else receipts,self.keys if keys is None else keys,
            writer_logins_disabled=not enabled)

    def test_classification_and_no_automatic_action(self):
        result=self.plan()
        self.assertEqual([r[2] for r in result["rows"]],
                         ["preserved","confirmed_after_cutoff_missing","preserved","not_observed"])
        self.assertIn(("DEMO-A",2,"revoked",None),result["key_history_gaps"])
        self.assertFalse(result["automatic_replay"])
        self.assertFalse(result["writer_reactivation"])
        self.assertTrue(result["manual_review_required"])

    def test_changed_and_missing_pre_cutoff(self):
        rows=(replace(self.old.receipts[0],digest="9"*64),self.old.receipts[1],
              replace(self.old.receipts[2],digest=None),self.old.receipts[3])
        result=self.plan(rows)
        self.assertEqual(result["rows"][0][2],"unexpected_or_changed")
        self.assertEqual(result["rows"][2][2],"missing_pre_cutoff")

    def test_incomplete_duplicate_and_unsorted_rejected(self):
        for rows in (self.old.receipts[:-1],self.old.receipts+(self.old.receipts[0],),self.old.receipts[::-1]):
            with self.assertRaises(Unavailable):
                self.plan(rows)

    def test_quarantine_required(self):
        with self.assertRaises(Unavailable):
            self.plan(enabled=True)
        with self.assertRaises(Unavailable):
            self.plan(keys=self.old.keys)

    def test_independent_tag_and_key_required(self):
        for evidence,key,tag in ((self.evidence,self.key,"0"*64),
            (replace(self.evidence,tag="0"*64),self.key,self.evidence.tag),
            (self.evidence,secrets.token_bytes(32),self.evidence.tag)):
            with self.assertRaises(Unavailable):
                compare(evidence,key,tag,self.old.receipts,self.keys,writer_logins_disabled=True)

    def test_source_disappearing_receipt_denied(self):
        invalid=replace(self.new,receipts=(replace(self.new.receipts[0],digest=None),*self.new.receipts[1:]))
        with self.assertRaises(Unavailable):
            seal(self.old,invalid,self.key)

    def test_stale_or_foreign_checkpoint_denied(self):
        for c in (self.old.checkpoint,replace(self.new.checkpoint,instance="f"*32)):
            with self.assertRaises(Unavailable):
                seal(self.old,replace(self.new,checkpoint=c),self.key)

    def test_terminal_key_cannot_be_reactivated_in_source(self):
        keys=(*self.new.keys[:2],KeyState("DEMO-B",1,"active"))
        with self.assertRaises(Unavailable):
            seal(self.old,replace(self.new,keys=keys),self.key)


if __name__=="__main__":
    unittest.main()
