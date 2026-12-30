import base64
from dataclasses import replace
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import Forbidden, Unavailable, Denied
from app.identity_mfa import STEP, totp_at
from app.quality_review import QualityReviewStore, TTL
from app.quality_target import QualityTargetStore, TargetSnapshot, initialize_quality_target
from app.secret_vault import KeyRing, key_id
from scripts.ci_quality_target import SocketTargetReader


class FakeReader:
    def __init__(self):
        self.rows = []
        self.result = None
        self.failure = False

    def read(self, tenant, kind, record):
        self.rows.append((tenant, kind, record))
        if self.failure:
            raise RuntimeError("synthetic-private-error")
        return self.result


class TargetTest(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "target.sqlite"
        self.mfa, self.audit, vault = (secrets.token_bytes(32) for _ in range(3))
        self.ring = KeyRing([vault])
        anchor = initialize_quality_target(self.path, self.mfa, self.ring, key_id(vault), self.audit)
        self.reader = FakeReader()
        self.now = 1800000000
        self.store = QualityTargetStore(self.path, self.mfa, self.ring, self.audit, anchor, reader=self.reader, clock=lambda: self.now)
        self.store.register_tenant("DEMO-A")
        self.author, _ = self.account("DEMO-A", "DEMO-AUTHOR", "analista")
        self.reviewer, self.seed = self.account("DEMO-A", "DEMO-REVIEWER", "gestor")
        self.target = "DEMO-R-" + secrets.token_hex(16)
        self.reader.result = TargetSnapshot("DEMO-A", "nc", self.target, 1, "aberta")

    def account(self, tenant, name, role):
        password = secrets.token_urlsafe(32)
        enrol = self.store.provision(tenant, name, role, password, ("nao-conformidades",))
        seed = base64.b32decode(enrol.manual_seed)
        self.store.activate(tenant, name, password, totp_at(seed, self.now//STEP))
        self.now += STEP
        return self.store.login(tenant, name, password, totp_at(seed, self.now//STEP)), seed

    def request(self, code="nc-cancel", version=1):
        return self.store.request_review(self.author, code, self.target, version)["intencao_demo"]

    def approve(self, code="nc-cancel", version=1, decision="accepted"):
        item = self.request(code, version)
        self.now += STEP
        self.store.decide_review(self.reviewer, item, decision, True, totp_at(self.seed, self.now//STEP))
        return item

    def test_match_no_capability(self):
        item = self.approve()
        result = self.store.observe(self.reviewer, item)
        self.assertTrue(result["somente_leitura"])
        self.assertFalse(result["autorizacao_de_execucao"])
        self.assertFalse(result["postgresql_alterado"])
        self.assertEqual(self.reader.rows, [("DEMO-A", "nc", self.target)])
        self.assertEqual(self.store.verify_integrity(), self.store.checkpoint)

    def test_pending_rejected_no_read(self):
        item = self.request()
        with self.assertRaises(Forbidden):
            self.store.observe(self.reviewer, item)
        item = self.approve(version=2, decision="rejected")
        with self.assertRaises(Forbidden):
            self.store.observe(self.reviewer, item)
        self.assertFalse(self.reader.rows)

    def test_only_signed_review_actor(self):
        item = self.approve()
        other, _ = self.account("DEMO-A", "DEMO-OTHER", "gestor")
        for token in (self.author, other):
            with self.assertRaises(Forbidden):
                self.store.observe(token, item)
        self.assertFalse(self.reader.rows)

    def test_same_username_other_tenant_no_read(self):
        item = self.approve()
        self.store.register_tenant("DEMO-B")
        other, _ = self.account("DEMO-B", "DEMO-REVIEWER", "gestor")
        with self.assertRaises(Forbidden):
            self.store.observe(other, item)
        self.assertFalse(self.reader.rows)

    def test_malformed_or_mismatched_snapshots_fail_closed(self):
        item = self.approve()
        original = self.reader.result
        for candidate in (None, {}, replace(original, tenant="DEMO-B"), replace(original, kind="audit"),
                          replace(original, record="DEMO-R-"+secrets.token_hex(16)), replace(original, version=2),
                          replace(original, version=True), replace(original, state="encerrada")):
            with self.subTest(candidate=type(candidate).__name__):
                self.reader.result = candidate
                with self.assertRaises(Forbidden):
                    self.store.observe(self.reviewer, item)

    def test_reader_error_redacted(self):
        item = self.approve()
        self.reader.failure = True
        with self.assertRaises(Unavailable) as exc:
            self.store.observe(self.reviewer, item)
        self.assertNotIn("synthetic-private-error", str(exc.exception))

    def test_requester_role_revoked_no_read(self):
        item = self.approve()
        self.store.set_scope("DEMO-A", "DEMO-AUTHOR", "analista", ())
        with self.assertRaises(Forbidden):
            self.store.observe(self.reviewer, item)
        self.assertFalse(self.reader.rows)

    def test_revoked_reviewer_no_read(self):
        item = self.approve()
        self.store.revoke(self.reviewer)
        with self.assertRaises(Denied):
            self.store.observe(self.reviewer, item)
        self.assertFalse(self.reader.rows)

    def test_expiration_no_read(self):
        item = self.approve()
        self.now += TTL
        with self.assertRaises(Forbidden):
            self.store.observe(self.reviewer, item)
        self.assertFalse(self.reader.rows)

    def test_previous_schema_refuses_open(self):
        with self.assertRaises(Unavailable):
            QualityReviewStore(self.path, self.mfa, self.ring, self.audit, self.store.checkpoint).verify_integrity()

    def test_readonly_adapter_fixed_scope(self):
        class Capture:
            def __init__(self):
                self.calls = []
            def sql(self, role, query):
                self.calls.append((role, query))
                return [role+":on:on"]
        lab = Capture()
        bridge = SocketTargetReader(lab)
        self.assertIsNone(bridge.read("DEMO-B", "nc", self.target))
        role, query = lab.calls[0]
        self.assertEqual(role, "qrp_demo_b")
        self.assertIn("BEGIN READ ONLY", query)
        self.assertIn("tenant_id='DEMO-B'", query)
        for tenant, kind, record in (("DEMO-C", "nc", self.target), ("DEMO-A", "bad", self.target), ("DEMO-A", "nc", "bad")):
            with self.assertRaises(Unavailable):
                bridge.read(tenant, kind, record)
        self.assertEqual(len(lab.calls), 1)
