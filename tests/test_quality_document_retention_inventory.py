"""Offline bridge tests only; SQL checks run separately in disposable CI."""
import json
import unittest
from scripts.ci_quality_document_retention_inventory import plan_snapshot


def snapshot(**changes):
    raw = {"tenant": "DEMO-A",
           "policy": {"version": 1, "rejected_days": 30, "superseded_days": 60, "obsolete_days": 90},
           "inventory": [{"tenant": "DEMO-A", "family": "DEMO-D-"+"1"*32,
                          "revision": 1, "record": "DEMO-R-"+"1"*32, "author": "DEMO-AUTHOR",
                          "content_ref": "DEMO-C-"+"1"*32, "created_date": "2026-12-01",
                          "last_date": "2026-12-02", "state": "rejeitada", "version": 2, "hold": "clear"}],
           "snapshot_complete": True, "review_authorized": False}
    raw.update(changes)
    return json.dumps(raw)


class InventoryBridgeTests(unittest.TestCase):
    def test_snapshot_cannot_authorize_review(self):
        p = plan_snapshot([snapshot()])
        self.assertEqual(p.decisions[0].status, "retained_unauthorized")
        self.assertFalse(p.automatic_deletion or p.metadata_deletion or p.receipt_deletion)

    def test_missing_or_duplicate_snapshot(self):
        for rows in ([], [snapshot(),snapshot()]):
            with self.subTest(rows=len(rows)), self.assertRaises(RuntimeError):
                plan_snapshot(rows)

    def test_forged_authorization_flag(self):
        with self.assertRaises(RuntimeError):
            plan_snapshot([snapshot(review_authorized=True)])

    def test_incomplete_snapshot(self):
        with self.assertRaises(RuntimeError):
            plan_snapshot([snapshot(snapshot_complete=False)])

    def test_hold_unknown(self):
        raw = json.loads(snapshot())
        raw["inventory"][0]["hold"] = "unknown"
        p = plan_snapshot([json.dumps(raw)])
        self.assertEqual(p.decisions[0].status, "retained_hold")
