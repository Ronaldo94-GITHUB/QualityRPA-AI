from dataclasses import replace
import secrets
import unittest

from app.identity import Forbidden,Unavailable
from app.quality_document_lifecycle import Document,Review,plan_document_decision,replay_history


class DocumentLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.record="DEMO-R-"+secrets.token_hex(16)
        self.other="DEMO-R-"+secrets.token_hex(16)
        self.docs=(Document("DEMO-A",self.record,"DEMO-AUTHOR"),
                   Document("DEMO-B",self.record,"DEMO-AUTHOR"),
                   Document("DEMO-A",self.other,"DEMO-AUTHOR"))
        self.review=Review("DEMO-A",self.record,"doc-approve",1,secrets.token_hex(16),
                           secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER","accepted")

    def propose(self,r=None,events=()):
        return plan_document_decision(self.docs,events,r or self.review)

    def test_approval_draft_to_current(self):
        plan=self.propose()
        self.assertEqual((plan.snapshot.state,plan.snapshot.version),("vigente",2))
        self.assertFalse(plan.execution_authorized)
        self.assertFalse(plan.persisted)
        self.assertFalse(plan.replay)
        self.assertEqual(replay_history(self.docs,())[0][("DEMO-A",self.record)].state,"rascunho")

    def test_accepted_rejection_moves_to_rejected(self):
        p=self.propose(replace(self.review,operation="doc-reject"))
        self.assertEqual((p.snapshot.state,p.snapshot.version),("rejeitada",2))

    def test_obsolete_requires_current(self):
        r=replace(self.review,operation="doc-obsolete",expected_version=2,intent=secrets.token_hex(16))
        with self.assertRaises(Forbidden):
            self.propose(r)
        p=self.propose(r,(self.propose().receipt,))
        self.assertEqual((p.snapshot.state,p.snapshot.version),("obsoleta",3))

    def test_exact_replay_after_later_transition(self):
        first=self.propose()
        second=self.propose(replace(self.review,operation="doc-obsolete",expected_version=2,
                                   intent=secrets.token_hex(16)),(first.receipt,))
        replay=self.propose(events=(first.receipt,second.receipt))
        self.assertTrue(replay.replay)
        self.assertEqual(replay.receipt,first.receipt)
        self.assertEqual((replay.snapshot.state,replay.snapshot.version),("obsoleta",3))

    def test_tamper_same_intent_denied(self):
        first=self.propose()
        for r in (replace(self.review,operation="doc-reject"),
                  replace(self.review,record=self.other),
                  replace(self.review,reviewer="DEMO-OTHER"),
                  replace(self.review,acceptance_tag=secrets.token_hex(32)),
                  replace(self.review,instance=secrets.token_hex(16))):
            with self.subTest(r=r.operation),self.assertRaises(Forbidden):
                self.propose(r,(first.receipt,))

    def test_tenant_same_record_and_intent_independent(self):
        a=self.propose()
        b=self.propose(replace(self.review,tenant="DEMO-B"),(a.receipt,))
        self.assertFalse(b.replay)
        self.assertEqual(b.snapshot.tenant,"DEMO-B")
        state,_,_=replay_history(self.docs,(a.receipt,b.receipt))
        self.assertEqual(state[("DEMO-A",self.record)].version,2)
        self.assertEqual(state[("DEMO-B",self.record)].version,2)

    def test_wrong_tenant_record_denied(self):
        with self.assertRaises(Forbidden):
            self.propose(replace(self.review,tenant="DEMO-B",record=self.other))

    def test_rejected_human_decision_denies_even_reject_operation(self):
        with self.assertRaises(Forbidden):
            self.propose(replace(self.review,operation="doc-reject",human_decision="rejected"))

    def test_requester_and_reviewer_independence(self):
        for r in (replace(self.review,reviewer=self.review.requester),
                  replace(self.review,requester="DEMO-OTHER")):
            with self.assertRaises(Forbidden):
                self.propose(r)

    def test_stale_and_new_duplicate_transition_denied(self):
        p=self.propose()
        for r in (replace(self.review,expected_version=True),replace(self.review,expected_version=2),
                  replace(self.review,intent=secrets.token_hex(16))):
            with self.assertRaises(Forbidden):
                self.propose(r,(p.receipt,))

    def test_terminal_rejection(self):
        rejected=self.propose(replace(self.review,operation="doc-reject"))
        for code,version in (("doc-approve",1),("doc-reject",1),("doc-obsolete",2)):
            with self.assertRaises(Forbidden):
                self.propose(replace(self.review,operation=code,expected_version=version,intent=secrets.token_hex(16)),
                             (rejected.receipt,))

    def test_tampered_history_fails_closed(self):
        e=self.propose().receipt
        for events in ((replace(e,to_state="obsoleta"),),(replace(e,binding_sha256="0"*64),),
                       (replace(e,from_version=True),),(e,e)):
            with self.assertRaises(Unavailable):
                replay_history(self.docs,events)

    def test_reordered_history_fails_closed(self):
        a=self.propose()
        b=self.propose(replace(self.review,operation="doc-obsolete",expected_version=2,
                               intent=secrets.token_hex(16)),(a.receipt,))
        with self.assertRaises(Unavailable):
            replay_history(self.docs,(b.receipt,a.receipt))

    def test_unsupported_scope_denied(self):
        for code in ("nc-plan","audit-approve","doc-delete",None):
            with self.assertRaises(Forbidden):
                self.propose(replace(self.review,operation=code))

    def test_duplicate_initial_documents_denied(self):
        with self.assertRaises(Unavailable):
            replay_history(self.docs+(self.docs[0],),())


if __name__=="__main__":
    unittest.main()
