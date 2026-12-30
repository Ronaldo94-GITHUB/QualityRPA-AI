import base64
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest

from app.identity import Denied, Forbidden, Limited, Unavailable
from app.identity_mfa import STEP, totp_at
from app.privacy_controls import PrivacyStore
from app.quality_review import QualityReviewStore, initialize_quality_review, review_contract_complete, TTL, MAX_FAILURES
from app.secret_vault import KeyRing, key_id

NC = ("nao-conformidades",)
SGQ = ("auditorias-qualidade",)


class QualityReviewTest(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "quality.sqlite"
        self.master, self.audit, vault = (secrets.token_bytes(32) for _ in range(3))
        self.ring = KeyRing([vault])
        self.genesis = initialize_quality_review(self.path, self.master, self.ring, key_id(vault), self.audit)
        self.now = 1800000000
        self.store = self.reopen(self.genesis)
        self.store.register_tenant("DEMO-A")
        self.author, _ = self.account("DEMO-A", "DEMO-AUTHOR", "analista")
        self.reviewer, self.seed = self.account("DEMO-A", "DEMO-REVIEWER", "gestor")
        self.target = "DEMO-R-" + secrets.token_hex(16)

    def reopen(self, anchor):
        return QualityReviewStore(self.path, self.master, self.ring, self.audit, anchor, clock=lambda: self.now)

    def account(self, tenant, user, role, modules=NC):
        password = secrets.token_urlsafe(32)
        enrol = self.store.provision(tenant, user, role, password, modules)
        seed = base64.b32decode(enrol.manual_seed)
        self.store.activate(tenant, user, password, totp_at(seed, self.now//STEP))
        self.now += STEP
        return self.store.login(tenant, user, password, totp_at(seed, self.now//STEP)), seed

    def request(self, token=None, code="nc-plan", version=1):
        return self.store.request_review(token if token is not None else self.author, code, self.target, version)["intencao_demo"]

    def fresh(self, seed=None):
        self.now += STEP
        return totp_at(seed if seed is not None else self.seed, self.now//STEP)

    def decision(self, identifier, code=None, token=None, decision="accepted", confirm=True):
        return self.store.decide_review(token if token is not None else self.reviewer, identifier, decision, confirm,
                                        code if code is not None else self.fresh())

    def sql(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            return db.execute(statement, args).fetchall()

    def test_real_mfa_and_role_contract(self):
        self.assertTrue(review_contract_complete())
        result = self.store.check_contract(self.author, "POST", "/api/v3/nc")
        self.assertTrue(result["mfa"])
        self.assertFalse(result["autorizacao_de_execucao"])
        with self.assertRaises(Forbidden):
            self.store.check_contract(self.author, "POST", "/api/v3/nc/transicoes", "aprovar_plano")
        self.assertTrue(self.store.check_contract(self.reviewer, "POST", "/api/v3/nc/transicoes", "aprovar_plano")["compatibilidade"])

    def test_independent_review_no_execution(self):
        identifier = self.request()
        r = self.decision(identifier)
        self.assertEqual(r["estado"], "accepted")
        for key in ("execucao_operacional", "autorizacao_de_execucao", "postgresql_alterado", "producao_autorizada"):
            self.assertIs(r[key], False)
        self.assertTrue(self.store.verify_integrity())
        self.assertEqual(self.sql("SELECT count(*) FROM synthetic_records"), [(0,)])

    def test_reject_terminal(self):
        identifier = self.request()
        self.assertEqual(self.decision(identifier, decision="rejected")["estado"], "rejected")
        with self.assertRaises(Forbidden):
            self.decision(identifier)

    def test_self_and_author_role_denied(self):
        identifier = self.request()
        with self.assertRaises(Forbidden):
            self.decision(identifier, token=self.author)

    def test_manager_cannot_request(self):
        with self.assertRaises(Forbidden):
            self.request(self.reviewer)

    def test_missing_grant_denied(self):
        token, _ = self.account("DEMO-A", "DEMO-OTHER", "analista", SGQ)
        with self.assertRaises(Forbidden):
            self.request(token)
        with self.assertRaises(Forbidden):
            self.store.check_contract(token, "POST", "/api/v3/nc")

    def test_cross_tenant_same_username_denied(self):
        identifier = self.request()
        self.store.register_tenant("DEMO-B")
        other, seed = self.account("DEMO-B", "DEMO-REVIEWER", "gestor")
        with self.assertRaises(Forbidden):
            self.decision(identifier, token=other, code=self.fresh(seed))
        self.assertEqual(self.decision(identifier)["estado"], "accepted")

    def test_no_grant_reviewer_denied(self):
        identifier = self.request()
        other, seed = self.account("DEMO-A", "DEMO-OTHER", "gestor", SGQ)
        with self.assertRaises(Forbidden):
            self.decision(identifier, token=other, code=self.fresh(seed))

    def test_sgq_review_uses_its_own_module_grant(self):
        author, _ = self.account("DEMO-A", "DEMO-SGQ-AUTHOR", "analista", SGQ)
        reviewer, seed = self.account("DEMO-A", "DEMO-SGQ-REVIEWER", "gestor", SGQ)
        identifier = self.request(author, code="audit-approve")
        with self.assertRaises(Forbidden):
            self.decision(identifier)
        self.assertEqual(self.decision(identifier, token=reviewer, code=self.fresh(seed))["estado"], "accepted")

    def test_duplicate_request_conservative(self):
        self.request()
        with self.assertRaises(Forbidden):
            self.request()
        self.assertTrue(self.request(version=2))

    def test_old_totp_and_explicit_confirmation(self):
        identifier = self.request()
        old = totp_at(self.seed, self.now//STEP)
        with self.assertRaises(Denied):
            self.decision(identifier, code=old)
        fresh = self.fresh()
        with self.assertRaises(Forbidden):
            self.decision(identifier, code=fresh, confirm=1)
        self.assertEqual(self.decision(identifier, code=fresh)["estado"], "accepted")

    def test_step_up_code_not_reusable_on_different_intent(self):
        first, second = self.request(), self.request(version=2)
        fresh = self.fresh()
        self.decision(first, code=fresh)
        with self.assertRaises(Denied):
            self.decision(second, code=fresh)
        self.assertEqual(self.decision(second)["estado"], "accepted")

    def test_step_up_rate_limit(self):
        identifier = self.request()
        for _ in range(MAX_FAILURES):
            with self.assertRaises(Denied):
                self.decision(identifier, code="not-a-code")
        with self.assertRaises(Limited):
            self.decision(identifier)

    def test_requester_revocation_invalidates_intent(self):
        identifier = self.request()
        self.store.set_scope("DEMO-A", "DEMO-AUTHOR", "analista", ())
        with self.assertRaises(Forbidden):
            self.decision(identifier)
        with self.assertRaises(Denied):
            self.request()

    def test_session_revoked(self):
        identifier = self.request()
        self.store.revoke(self.reviewer)
        with self.assertRaises(Denied):
            self.decision(identifier)

    def test_tenant_suspension(self):
        identifier = self.request()
        self.store.transition_tenant("DEMO-A", "suspended")
        with self.assertRaises(Denied):
            self.decision(identifier)

    def test_expired_intent(self):
        identifier = self.request()
        self.now += TTL
        with self.assertRaises(Forbidden):
            self.decision(identifier)

    def test_restart_and_tamper_fail_closed(self):
        identifier = self.request()
        anchor = self.store.checkpoint
        self.store = self.reopen(anchor)
        self.decision(identifier)
        self.sql("UPDATE identity_audit SET event='q32:review_denied' WHERE event LIKE 'q32:review:%'")
        with self.assertRaises(Unavailable):
            self.store.verify_integrity()

    def test_audit_failure_rolls_back_fresh_factor(self):
        identifier = self.request()
        fresh = self.fresh()
        before = self.store.checkpoint
        self.sql("CREATE TRIGGER stop_q32 BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.decision(identifier, code=fresh)
        self.assertEqual(self.store.checkpoint, before)
        self.sql("DROP TRIGGER stop_q32")
        self.assertEqual(self.decision(identifier, code=fresh)["estado"], "accepted")

    def test_unknown_or_malformed_input_rejected(self):
        for code in ("unknown", "nc-plan:bad", None):
            with self.subTest(code=code), self.assertRaises(Forbidden):
                self.request(code=code)
        with self.assertRaises(Forbidden):
            self.store.request_review(self.author, "nc-plan", "real-data", 1)
        with self.assertRaises(Forbidden):
            self.request(version=True)
        with self.assertRaises(Forbidden):
            self.store.check_contract(self.author, "POST", "/api/v3/nc/transicoes")

    def test_previous_schema_cannot_open(self):
        with self.assertRaises(Unavailable):
            PrivacyStore(self.path, self.master, self.ring, self.audit, self.store.checkpoint).verify_integrity()
