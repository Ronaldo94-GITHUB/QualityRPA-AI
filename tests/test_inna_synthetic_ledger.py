from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from uuid import uuid4

from app.inna_loss_contract import ContractError
from app.inna_service_auth import AuthRejected, METHOD, PATH, SCOPE, SyntheticCredential, sign_fixture
from app.inna_synthetic_ledger import EventConflict, LedgerUnavailable, SyntheticLedger, SyntheticLossConnector

ROOT = Path(__file__).resolve().parents[1]
BODY = (ROOT / "integrations/inna/example.synthetic.json").read_bytes()
NOW = 1_800_000_000
TENANT = "synthetic-tenant-a"
OTHER = "synthetic-tenant-b"


class SyntheticLedgerTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix="qualityrpa-inna-tests-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "pilot.sqlite"
        self.ledger = SyntheticLedger.create(self.db)
        self.key = SyntheticCredential("synthetic-ledger-a", secrets.token_bytes(32),
                                      TENANT, SCOPE, NOW-300, NOW+300)
        self.other = SyntheticCredential("synthetic-ledger-b", secrets.token_bytes(32),
                                        OTHER, SCOPE, NOW-300, NOW+300)
        self.now = NOW
        self.connector = self.make()

    def make(self, ledger=None, keys=None):
        return SyntheticLossConnector([self.key, self.other] if keys is None else keys,
                                     self.ledger if ledger is None else ledger,
                                     clock=lambda: self.now)

    def send(self, body=BODY, key=None, connector=None, envelope=None, tenant=None):
        key = key or self.key
        signed = envelope or sign_fixture(body, key, self.now, str(uuid4()))
        return (connector or self.connector).process(body, signed,
            expected_tenant=tenant or key.tenant, method=METHOD, path=PATH)

    def counts(self, db=None):
        with closing(sqlite3.connect(db or self.db)) as conn:
            return tuple(conn.execute("SELECT count(*) FROM "+table).fetchone()[0]
                         for table in ("nonce_claims", "loss_events"))

    def test_persistent_replay_rejected_after_reopen(self):
        signed = sign_fixture(BODY, self.key, NOW, str(uuid4()))
        first = self.send(envelope=signed)
        restart = self.make(SyntheticLedger(self.db))
        with self.assertRaises(AuthRejected):
            self.send(connector=restart, envelope=signed)
        self.assertFalse(first.idempotent_replay)
        self.assertEqual(self.counts(), (1, 1))

    def test_event_retry_fresh_nonce_after_reopen(self):
        first = self.send()
        second = self.send(connector=self.make(SyntheticLedger(self.db)))
        self.assertFalse(first.idempotent_replay)
        self.assertTrue(second.idempotent_replay)
        self.assertEqual(first.result, second.result)
        self.assertEqual(self.counts(), (2, 1))

    def test_semantically_equivalent_json(self):
        self.send()
        formatted = json.dumps(json.loads(BODY), sort_keys=True, indent=4).encode()
        self.assertTrue(self.send(body=formatted).idempotent_replay)
        self.assertEqual(self.counts(), (2, 1))

    def test_same_event_with_changed_input_rejected(self):
        self.send()
        changed = json.dumps({**json.loads(BODY), "scrap_units": 9}).encode()
        with self.assertRaises(EventConflict):
            self.send(body=changed)
        self.assertEqual(self.counts(), (2, 1))

    def test_tenant_scope_and_separate_events(self):
        self.send()
        with self.assertRaises(AuthRejected):
            self.send(tenant=OTHER)
        self.assertFalse(self.send(key=self.other).idempotent_replay)
        self.assertEqual(self.counts(), (2, 2))

    def test_event_idempotent_across_key_rotation(self):
        self.send()
        new_key = SyntheticCredential("synthetic-new-ledger", secrets.token_bytes(32),
                                      TENANT, SCOPE, NOW-300, NOW+300)
        rotated = self.make(SyntheticLedger(self.db), keys=[new_key])
        self.assertTrue(self.send(key=new_key, connector=rotated).idempotent_replay)
        self.assertEqual(self.counts(), (2, 1))

    def test_never_charge_or_authorize(self):
        receipt = self.send()
        self.assertEqual(receipt.result["estimated_total_cost_cents"], 27000)
        self.assertIs(receipt.result["action_authorized"], False)
        self.assertIs(receipt.result["review_required"], True)

    def test_invalid_signature_or_contract_not_recorded(self):
        signed = sign_fixture(BODY, self.key, NOW, str(uuid4()))
        with self.assertRaises(AuthRejected):
            self.send(envelope={**signed, "signature": "0"*64})
        self.assertEqual(self.counts(), (0, 0))
        with self.assertRaises(ContractError):
            self.send(body=b'{"mode":"production"}')
        self.assertEqual(self.counts(), (1, 0))

    def test_atomic_concurrent_event_admission(self):
        connectors = [self.make(SyntheticLedger(self.db)) for _ in range(8)]
        def attempt(i):
            return self.send(connector=connectors[i%8]).idempotent_replay
        with ThreadPoolExecutor(max_workers=8) as pool:
            flags = list(pool.map(attempt, range(16)))
        self.assertEqual(flags.count(False), 1)
        self.assertEqual(flags.count(True), 15)
        self.assertEqual(self.counts(), (16, 1))

    def test_atomic_concurrent_nonce_admission(self):
        signed = sign_fixture(BODY, self.key, NOW, str(uuid4()))
        connectors = [self.make(SyntheticLedger(self.db)) for _ in range(8)]
        def attempt(i):
            try:
                self.send(connector=connectors[i%8], envelope=signed)
                return True
            except AuthRejected:
                return False
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(16))), 1)
        self.assertEqual(self.counts(), (1, 1))

    def test_separate_os_process_cannot_reclaim_nonce(self):
        nonce = str(uuid4())
        self.ledger.claim(self.key.key_id, nonce, NOW, NOW+60)
        script = """
import sys
from app.inna_synthetic_ledger import SyntheticLedger
from app.inna_service_auth import AuthRejected
try:
    SyntheticLedger(sys.argv[1]).claim(sys.argv[2],sys.argv[3],int(sys.argv[4]),int(sys.argv[4])+60)
except AuthRejected:
    print("REPLAY_REJECTED")
else:
    raise SystemExit(1)
"""
        proc = subprocess.run([sys.executable,"-c",script,str(self.db),self.key.key_id,
                               nonce,str(NOW)], cwd=ROOT, capture_output=True, text=True,
                              timeout=15, check=False)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("REPLAY_REJECTED", proc.stdout)

    def test_nonce_capacity_retention_and_clock_rollback(self):
        db = Path(self.tmp.name)/"capacity.sqlite"
        ledger = SyntheticLedger.create(db,max_nonces=1)
        nonce = str(uuid4())
        ledger.claim(self.key.key_id, nonce, NOW, NOW+60)
        with self.assertRaises(AuthRejected):
            SyntheticLedger(db).claim(self.key.key_id,str(uuid4()),NOW,NOW+60)
        with self.assertRaises(AuthRejected):
            ledger.claim(self.key.key_id,nonce,NOW+60,NOW+60)
        SyntheticLedger(db).claim(self.key.key_id,str(uuid4()),NOW+61,NOW+121)
        with self.assertRaises(AuthRejected):
            SyntheticLedger(db).claim(self.key.key_id,nonce,NOW,NOW+60)

    def test_event_capacity_never_evicts(self):
        db = Path(self.tmp.name)/"events.sqlite"
        ledger = SyntheticLedger.create(db,max_events=1)
        connector = self.make(ledger)
        self.send(connector=connector)
        changed = json.dumps({**json.loads(BODY),"event_id":str(uuid4())}).encode()
        with self.assertRaises(LedgerUnavailable):
            self.send(body=changed,connector=connector)
        self.assertTrue(self.send(connector=connector).idempotent_replay)
        self.assertEqual(self.counts(db), (3,1))

    def test_unrelated_database_and_existing_file_untouched(self):
        unrelated = Path(self.tmp.name)/"unrelated.sqlite"
        with closing(sqlite3.connect(unrelated)) as conn:
            conn.execute("CREATE TABLE preserved(marker TEXT)")
            conn.execute("INSERT INTO preserved VALUES ('keep')")
            conn.commit()
        before = unrelated.read_bytes()
        with self.assertRaises(LedgerUnavailable):
            SyntheticLedger.create(unrelated)
        with self.assertRaises(LedgerUnavailable):
            SyntheticLedger(unrelated)
        self.assertEqual(unrelated.read_bytes(), before)
        with self.assertRaises(LedgerUnavailable):
            SyntheticLedger.create(self.db)
        self.assertEqual(self.counts(), (0,0))

    def test_missing_or_invalid_schema_fails_closed(self):
        missing = Path(self.tmp.name)/"missing.sqlite"
        with self.assertRaises(LedgerUnavailable):
            SyntheticLedger(missing)
        self.assertFalse(missing.exists())
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("PRAGMA user_version=2")
        with self.assertRaises(LedgerUnavailable):
            self.send()

    def test_corrupt_receipt_never_returned(self):
        self.send()
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("UPDATE loss_events SET result='{}'")
            conn.commit()
        with self.assertRaises(LedgerUnavailable):
            self.send()

    def test_database_has_no_raw_body_signature_or_key(self):
        signed = sign_fixture(BODY,self.key,NOW,str(uuid4()))
        self.send(envelope=signed)
        with closing(sqlite3.connect(self.db)) as conn:
            dump = "\n".join(conn.iterdump())
        self.assertNotIn(signed["signature"],dump)
        self.assertNotIn(self.key.secret.hex(),dump)
        self.assertNotIn("idle_resource_cost_per_hour_cents",dump)
        self.assertNotIn(BODY.decode(),dump)

    def test_locked_database_fails_closed(self):
        with closing(sqlite3.connect(self.db)) as conn:
            conn.execute("BEGIN IMMEDIATE")
            with self.assertRaises(LedgerUnavailable):
                self.send()
            conn.rollback()
        self.assertEqual(self.counts(), (0,0))


if __name__ == "__main__":
    unittest.main()
