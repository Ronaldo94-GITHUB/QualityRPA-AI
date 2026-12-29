import secrets
import sqlite3
import tempfile
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from app.audit_integrity import AuditChain, AuditUnavailable, initialize


class TestAuditIntegrity(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "audit.sqlite"
        self.key = secrets.token_bytes(32)
        self.genesis = initialize(self.path, self.key)
        self.chain = AuditChain(self.path, self.key)

    def add(self, anchor):
        return self.chain.append(anchor, "DEMO-ORG", "DEMO-ADMIN", "login_allowed")

    def edit(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql, args)

    def test_edit_commits_and_closes_connection(self):
        connection = sqlite3.connect(self.path)
        with patch("sqlite3.connect", return_value=connection):
            self.edit("PRAGMA user_version=2")
        with self.assertRaises(sqlite3.ProgrammingError):
            connection.execute("SELECT 1")
        with closing(sqlite3.connect(self.path)) as check:
            self.assertEqual(check.execute("PRAGMA user_version").fetchone()[0], 2)

    def test_empty_and_reopen(self):
        self.assertEqual(AuditChain(self.path, self.key).verify(self.genesis), self.genesis)

    def test_append_and_prefix(self):
        first = self.add(self.genesis)
        second = self.add(first)
        self.assertEqual(second.count, 2)
        self.assertEqual(self.chain.verify(first), second)
        self.assertEqual(self.chain.verify(second), second)

    def test_stale_anchor_cannot_append(self):
        first = self.add(self.genesis)
        with self.assertRaises(AuditUnavailable):
            self.add(self.genesis)
        self.assertEqual(self.chain.verify(first), first)

    def test_missing_database_not_created(self):
        target = self.path.with_name("missing.sqlite")
        with self.assertRaises(AuditUnavailable):
            AuditChain(target, self.key).verify(self.genesis)
        self.assertFalse(target.exists())

    def test_existing_file_not_overwritten(self):
        with self.assertRaises(AuditUnavailable):
            initialize(self.path, self.key)
        self.assertEqual(self.chain.verify(self.genesis), self.genesis)

    def test_wrong_key(self):
        with self.assertRaises(AuditUnavailable):
            AuditChain(self.path, secrets.token_bytes(32)).verify(self.genesis)

    def test_invalid_key(self):
        with self.assertRaises(AuditUnavailable):
            AuditChain(self.path, b"short")

    def test_forged_checkpoint(self):
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(replace(self.genesis, head="0"*64))

    def test_other_instance(self):
        other = initialize(self.path.with_name("other.sqlite"), self.key)
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(other)

    def test_mutation(self):
        first = self.add(self.genesis)
        self.edit("UPDATE audit_events SET event='access_denied' WHERE seq=1")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(first)

    def test_timestamp_mutation(self):
        first = self.add(self.genesis)
        self.edit("UPDATE audit_events SET ts=ts+1 WHERE seq=1")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(first)

    def test_tenant_mutation(self):
        first = self.add(self.genesis)
        self.edit("UPDATE audit_events SET tenant='DEMO-OTHER' WHERE seq=1")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(first)

    def test_middle_deletion(self):
        second = self.add(self.add(self.genesis))
        self.edit("DELETE FROM audit_events WHERE seq=1")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(second)

    def test_tail_deletion_anchored(self):
        first = self.add(self.genesis)
        second = self.add(first)
        self.edit("DELETE FROM audit_events WHERE seq=2")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(second)
        # A historical checkpoint alone cannot detect deletion after it.
        self.assertEqual(self.chain.verify(first), first)

    def test_unknown_event_and_non_demo_identity(self):
        for args in [("DEMO-ORG", "DEMO-ADMIN", "arbitrary_message"),
                     ("customer", "DEMO-ADMIN", "login_allowed"),
                     ("DEMO-ORG", "real-person", "login_allowed")]:
            with self.subTest(args=args), self.assertRaises(AuditUnavailable):
                self.chain.append(self.genesis, *args)
        self.assertEqual(self.chain.verify(self.genesis), self.genesis)

    def test_capacity_denies_without_change(self):
        first = self.add(self.genesis)
        with patch("app.audit_integrity.MAX_EVENTS", 1):
            with self.assertRaises(AuditUnavailable):
                self.add(first)
            self.assertEqual(self.chain.verify(first), first)

    def test_concurrent_writers_same_checkpoint(self):
        def attempt(_):
            try:
                return self.add(self.genesis)
            except AuditUnavailable:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes = list(pool.map(attempt, range(2)))
        successes = [x for x in outcomes if x is not None]
        self.assertEqual(len(successes), 1)
        self.assertEqual(self.chain.verify(self.genesis), successes[0])

    def test_transaction_rolls_back_on_insert_failure(self):
        self.edit("CREATE TRIGGER reject_insert BEFORE INSERT ON audit_events BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(AuditUnavailable):
            self.add(self.genesis)
        self.assertEqual(self.chain.verify(self.genesis), self.genesis)

    def test_transaction_rolls_back_on_silent_insert_mutation(self):
        self.edit("CREATE TRIGGER alter_insert AFTER INSERT ON audit_events BEGIN UPDATE audit_events SET event='access_denied' WHERE seq=NEW.seq; END")
        with self.assertRaises(AuditUnavailable):
            self.add(self.genesis)
        self.assertEqual(self.chain.verify(self.genesis), self.genesis)

    def test_wrong_schema(self):
        self.edit("PRAGMA user_version=2")
        with self.assertRaises(AuditUnavailable):
            self.chain.verify(self.genesis)

    def test_no_key_in_repr(self):
        self.assertNotIn(self.key.hex(), repr(self.chain))


if __name__ == "__main__":
    unittest.main()
