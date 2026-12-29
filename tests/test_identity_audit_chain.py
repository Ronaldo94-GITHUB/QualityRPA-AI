"""IND27-B tests: real disposable SQLite + MFA, no operational data."""
import base64
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Denied, Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.identity_zero_trust import ZeroTrustStore
from app.secret_vault import KeyRing, VaultStore, key_id
from app.identity_audit_chain import AuditedVaultStore, initialize_audited_vault


class IntegratedAuditTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "audit.sqlite"
        self.mfa, self.audit, self.vault, self.next_vault = (secrets.token_bytes(32) for _ in range(4))
        self.ring = KeyRing([self.vault, self.next_vault])
        self.genesis = initialize_audited_vault(self.path, self.mfa, self.ring,
                                                key_id(self.vault), self.audit)
        self.now = 1800000000
        self.store = self.reopen(self.genesis)

    def reopen(self, checkpoint, key=None):
        return AuditedVaultStore(self.path, self.mfa, self.ring, key or self.audit,
                                 checkpoint, clock=lambda: self.now)

    def edit(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(statement, args)

    def rows(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(statement, args).fetchall()

    def account(self, tenant, user="DEMO-ADMIN", role="administrador", modules=("estoque",)):
        password = secrets.token_urlsafe(32)
        enrolment = self.store.provision(tenant, user, role, password, modules)
        seed = base64.b32decode(enrolment.manual_seed)
        self.store.activate(tenant, user, password, totp_at(seed, self.now // STEP))
        self.now += STEP
        token = self.store.login(tenant, user, password, totp_at(seed, self.now // STEP))
        return token, password, seed

    def test_empty_and_register_restart(self):
        self.assertEqual(self.store.verify_integrity(), self.genesis)
        self.store.register_tenant("DEMO-A")
        anchor = self.store.checkpoint
        self.assertEqual(anchor.count, 1)
        self.assertEqual(self.reopen(anchor).verify_integrity(), anchor)

    def test_schema_isolation(self):
        for cls, args in ((ZeroTrustStore, (self.mfa,)), (VaultStore, (self.mfa, self.ring))):
            with self.subTest(cls=cls), self.assertRaises(Unavailable):
                cls(self.path, *args).register_tenant("DEMO-A")

    def test_stale_handle_and_wrong_key_fail_closed(self):
        self.store.register_tenant("DEMO-A")
        with self.assertRaises(Unavailable):
            self.reopen(self.genesis).register_tenant("DEMO-B")
        with self.assertRaises(Unavailable):
            self.reopen(self.store.checkpoint, secrets.token_bytes(32)).verify_integrity()
        self.assertEqual(self.rows("SELECT tenant FROM tenants"), [("DEMO-A",)])

    def test_key_separation(self):
        for key in (self.mfa, self.vault):
            with self.subTest(key_type="reuse"), self.assertRaises(Unavailable):
                self.reopen(self.genesis, key)

    def test_metadata_and_event_tamper(self):
        self.store.register_tenant("DEMO-A")
        anchor = self.store.checkpoint
        self.edit("UPDATE identity_audit SET event='tenant_retired_sessions_revoked'")
        with self.assertRaises(Unavailable):
            self.reopen(anchor).verify_integrity()
        with self.assertRaises(Unavailable):
            self.store.register_tenant("DEMO-B")
        self.assertEqual(self.rows("SELECT tenant FROM tenants"), [("DEMO-A",)])

    def test_anchored_tail_deletion(self):
        self.store.register_tenant("DEMO-A")
        self.store.register_tenant("DEMO-B")
        anchor = self.store.checkpoint
        self.edit("DELETE FROM audit_chain_tags WHERE id=2")
        self.edit("DELETE FROM identity_audit WHERE id=2")
        with self.assertRaises(Unavailable):
            self.reopen(anchor).verify_integrity()

    def test_two_handles_fail_closed_on_stale_writer(self):
        from concurrent.futures import ThreadPoolExecutor
        handles = [self.reopen(self.genesis), self.reopen(self.genesis)]
        def register(pair):
            index, handle = pair
            try:
                handle.register_tenant("DEMO-" + str(index))
                return handle.checkpoint
            except Unavailable:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(register, enumerate(handles)))
        successes = [r for r in results if r is not None]
        self.assertEqual(len(successes), 1)
        self.assertEqual(self.reopen(successes[0]).verify_integrity(), successes[0])
        self.assertEqual(len(self.rows("SELECT tenant FROM tenants")), 1)

    def test_tag_tamper(self):
        self.store.register_tenant("DEMO-A")
        self.edit("UPDATE audit_chain_tags SET tag=?", ("0" * 64,))
        with self.assertRaises(Unavailable):
            self.store.verify_integrity()

    def test_audit_failure_rolls_back_tenant_and_checkpoint(self):
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.store.register_tenant("DEMO-A")
        self.assertEqual(self.store.checkpoint, self.genesis)
        self.assertEqual(self.rows("SELECT tenant FROM tenants"), [])
        self.assertEqual(self.rows("SELECT id FROM identity_audit"), [])

    def test_post_write_verification_reverts_silent_tamper(self):
        self.edit("CREATE TRIGGER change_event AFTER INSERT ON audit_chain_tags BEGIN UPDATE identity_audit SET event='login_denied' WHERE id=NEW.id; END")
        with self.assertRaises(Unavailable):
            self.store.register_tenant("DEMO-A")
        self.assertEqual(self.store.checkpoint, self.genesis)
        self.assertEqual(self.rows("SELECT tenant FROM tenants"), [])

    def test_capacity_no_pruning_and_atomic_denial(self):
        self.store.register_tenant("DEMO-A")
        anchor = self.store.checkpoint
        self.now += 40 * 86400
        with patch("app.identity_audit_chain.MAX_EVENTS", 1):
            with self.assertRaises(Unavailable):
                self.store.register_tenant("DEMO-B")
            self.assertEqual(self.store.verify_integrity(), anchor)
        self.assertEqual(self.rows("SELECT tenant FROM tenants"), [("DEMO-A",)])

    def test_mfa_rbac_audit_tenant_scope_and_revoke(self):
        for tenant in ("DEMO-A", "DEMO-B"):
            self.store.register_tenant(tenant)
        a, _, _ = self.account("DEMO-A")
        b, _, _ = self.account("DEMO-B")
        reader, _, _ = self.account("DEMO-A", "DEMO-READER", "leitor")
        author, _, _ = self.account("DEMO-A", "DEMO-AUTHOR", "analista")
        reviewer, _, _ = self.account("DEMO-A", "DEMO-REVIEWER", "gestor")
        other_author, _, _ = self.account("DEMO-B", "DEMO-AUTHOR", "analista")
        record = self.store.create_record(author, "estoque")["id"]
        with self.assertRaises(Forbidden):
            self.store.submit_record(other_author, "estoque", record)
        self.store.submit_record(author, "estoque", record)
        self.store.review_record(reviewer, "estoque", record, "validado_demo")
        with self.assertRaises(Forbidden):
            self.store.list_audit(reader)
        with self.assertRaises(Forbidden):
            self.store.module_audit(reader, "estoque")
        self.assertTrue(any(record in r["evento"] for r in self.store.module_audit(a, "estoque")["eventos"]))
        self.assertFalse(any(record in r["evento"] for r in self.store.module_audit(b, "estoque")["eventos"]))
        self.assertFalse(any(record in r["evento"] for r in self.store.list_audit(a)))
        self.assertTrue(any(r["evento"] == "login_succeeded" for r in self.store.list_audit(a)))
        self.store.transition_tenant("DEMO-A", "suspended")
        with self.assertRaises(Denied):
            self.store.whoami(a)
        self.assertTrue(self.store.whoami(b)["tenant_verified"])
        self.assertEqual(self.store.verify_integrity(), self.store.checkpoint)

    def test_failed_audit_rolls_back_business_record(self):
        self.store.register_tenant("DEMO-A")
        token, _, _ = self.account("DEMO-A", role="analista")
        anchor = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.store.create_record(token, "estoque")
        self.assertEqual(self.rows("SELECT record_id FROM synthetic_records"), [])
        self.assertEqual(self.store.checkpoint, anchor)

    def test_failed_login_audit_rolls_back_session_and_totp(self):
        self.store.register_tenant("DEMO-A")
        password = secrets.token_urlsafe(32)
        e = self.store.provision("DEMO-A", "DEMO-ADMIN", "administrador", password, ("estoque",))
        seed = base64.b32decode(e.manual_seed)
        self.store.activate("DEMO-A", "DEMO-ADMIN", password, totp_at(seed, self.now // STEP))
        self.now += STEP
        code = totp_at(seed, self.now // STEP)
        anchor = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.store.login("DEMO-A", "DEMO-ADMIN", password, code)
        self.assertEqual(self.rows("SELECT digest FROM sessions"), [])
        self.assertEqual(self.store.checkpoint, anchor)
        self.edit("DROP TRIGGER stop_tag")
        token = self.store.login("DEMO-A", "DEMO-ADMIN", password, code)
        self.assertTrue(self.store.whoami(token)["mfa_verified"])

    def test_vault_proof_rotation_and_audit(self):
        self.store.register_tenant("DEMO-A")
        token, _, _ = self.account("DEMO-A", modules=("erp",))
        self.store.provision_demo("DEMO-A", "erp")
        challenge = secrets.token_bytes(32)
        proof = self.store.demo_proof(token, "erp", challenge)
        self.store.rotate_key(key_id(self.next_vault))
        self.assertEqual(self.store.demo_proof(token, "erp", challenge), proof)
        self.assertTrue(any("vault_proof_allowed" in r["evento"] for r in self.store.module_audit(token, "erp")["eventos"]))
        self.assertNotIn(self.audit, self.path.read_bytes())
        self.assertEqual(self.store.verify_integrity(), self.store.checkpoint)

    def test_scope_revocation_and_logout_are_anchored(self):
        self.store.register_tenant("DEMO-A")
        token, password, seed = self.account("DEMO-A")
        self.store.revoke(token)
        with self.assertRaises(Denied):
            self.store.whoami(token)
        self.now += STEP
        renewed = self.store.login("DEMO-A", "DEMO-ADMIN", password, totp_at(seed, self.now // STEP))
        self.store.set_scope("DEMO-A", "DEMO-ADMIN", "leitor", ())
        with self.assertRaises(Denied):
            self.store.whoami(renewed)
        events = self.rows("SELECT event FROM identity_audit")
        self.assertIn(("logout",), events)
        self.assertIn(("rbac_scope_changed_sessions_revoked",), events)
        self.assertEqual(self.store.verify_integrity(), self.store.checkpoint)

    def test_vault_write_rolls_back_on_audit_failure(self):
        self.store.register_tenant("DEMO-A")
        anchor = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.store.provision_demo("DEMO-A", "erp")
        self.assertEqual(self.rows("SELECT * FROM vault_records"), [])
        self.assertEqual(self.rows("SELECT * FROM vault_nonces"), [])
        self.assertEqual(self.store.checkpoint, anchor)

    def test_unknown_login_audited_without_unverified_identifier(self):
        with self.assertRaises(Denied):
            self.store.login("DEMO-UNKNOWN", "DEMO-UNKNOWN", secrets.token_urlsafe(32), "123456")
        self.assertEqual(self.rows("SELECT tenant,username,event FROM identity_audit"),
                         [(None, None, "login_denied")])
        self.assertEqual(self.store.checkpoint.count, 1)


if __name__ == "__main__":
    unittest.main()
