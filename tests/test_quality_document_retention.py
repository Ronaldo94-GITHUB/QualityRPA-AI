import unittest
from dataclasses import replace
from datetime import date, datetime, timedelta

from app.identity import Unavailable
from app.quality_document_retention import Policy, Revision, plan_retention

TODAY = date(2026, 12, 30)
OLD = TODAY - timedelta(days=30)
POLICY = Policy("DEMO-A", 1, 30, 60, 90)


def row(i=1, **changes):
    r = Revision("DEMO-A", "DEMO-D-" + f"{i:032x}", 1, "DEMO-R-" + f"{i:032x}",
                 "DEMO-USER", "DEMO-C-" + f"{i:032x}", OLD, OLD, "rejeitada", 2, "clear")
    return replace(r, **changes)


def plan(*rows, policy=POLICY, complete=True, authorized=True, as_of=TODAY):
    return plan_retention(policy, as_of, rows, inventory_complete=complete, review_authorized=authorized)


class RetentionTests(unittest.TestCase):
    def test_boundary(self):
        a = plan(row())
        self.assertEqual(a.decisions[0].status, "eligible_for_manual_review")
        self.assertEqual(plan(row(), as_of=TODAY-timedelta(days=1)).decisions[0].status, "retained_period")
        self.assertFalse(a.automatic_deletion or a.metadata_deletion or a.receipt_deletion or a.production)

    def test_active_states_always_retained(self):
        for state, version in (("rascunho", 1), ("vigente", 2)):
            with self.subTest(state=state):
                self.assertEqual(plan(row(state=state, version=version)).decisions[0].status, "retained_active")

    def test_hold(self):
        for hold in ("active", "unknown"):
            with self.subTest(hold=hold):
                self.assertEqual(plan(row(hold=hold)).decisions[0].status, "retained_hold")

    def test_shared_reference(self):
        a = row()
        for b in (row(2, content_ref=a.content_ref, state="vigente"),
                  row(2, content_ref=a.content_ref, hold="active"),
                  row(2, content_ref=a.content_ref, last_date=TODAY)):
            with self.subTest(b=b):
                self.assertEqual(plan(a, b).decisions[0].status, "retained_shared")
        self.assertTrue(all(d.status == "eligible_for_manual_review" for d in
                            plan(a, row(2, content_ref=a.content_ref)).decisions))

    def test_completeness_and_authority(self):
        self.assertEqual(plan(row(), complete=False).decisions[0].status, "retained_incomplete")
        self.assertEqual(plan(row(), authorized=False).decisions[0].status, "retained_unauthorized")

    def test_tenant_isolation(self):
        b = row(tenant="DEMO-B")
        with self.assertRaises(Unavailable):
            plan(row(), b)
        self.assertEqual(plan(b, policy=replace(POLICY, tenant="DEMO-B")).tenant, "DEMO-B")

    def test_corrupt_inventory(self):
        a = row()
        invalid = [(a, a), (replace(a, revision=2),), (a, row(2, family=a.family, revision=1)),
                   (replace(a, state="vigente", version=1),), (replace(a, hold=None),),
                   (replace(a, last_date=TODAY+timedelta(days=1)),),
                   (replace(a, content_ref="arbitrary-object"),), (replace(a, revision=True),),
                   (replace(a, created_date=datetime(2026, 1, 1)),)]
        for rows in invalid:
            with self.subTest(rows=rows), self.assertRaises(Unavailable):
                plan(*rows)

    def test_policy_validation(self):
        for p in (replace(POLICY, rejected_days=0), replace(POLICY, version=True),
                  replace(POLICY, obsolete_days=36501), replace(POLICY, tenant="DEFAULT")):
            with self.subTest(p=p), self.assertRaises(Unavailable):
                plan(row(), policy=p)
        with self.assertRaises(Unavailable):
            plan(row(), complete=1)

    def test_state_periods(self):
        for state, days in (("substituida", 60), ("obsoleta", 90)):
            r = row(state=state, version=3, created_date=TODAY-timedelta(days=days),
                    last_date=TODAY-timedelta(days=days))
            with self.subTest(state=state):
                self.assertEqual(plan(r).decisions[0].status, "eligible_for_manual_review")
                self.assertEqual(plan(r, as_of=TODAY-timedelta(days=1)).decisions[0].status, "retained_period")

    def test_digest_binds_inputs_and_is_order_independent(self):
        a, b = row(), row(2)
        original = plan(a, b).digest
        self.assertEqual(original, plan(b, a).digest)
        variations = (plan(a, replace(b, hold="active")), plan(a, b, complete=False),
                      plan(a, b, authorized=False), plan(a, b, policy=replace(POLICY, version=2)),
                      plan(a, b, as_of=TODAY+timedelta(days=1)),
                      plan(a, replace(b, author="DEMO-OTHER")))
        self.assertTrue(all(p.digest != original for p in variations))
