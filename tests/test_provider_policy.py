"""Provider governance tests with disposable SQLite, actual MFA and audit chain."""
import base64
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Denied, Forbidden, Limited, Unavailable
from app.identity_mfa import STEP, totp_at
from app.identity_audit_chain import AuditedVaultStore, initialize_audited_vault
from app.secret_vault import KeyRing, key_id, VaultStore
from app.provider_policy import (
    ProviderPolicyStore, initialize_provider_policy, LOCAL, TOPICS, _local_topic,
)


class ProviderPolicyTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "provider.sqlite"
        self.mfa, self.audit, vault = (secrets.token_bytes(32) for _ in range(3))
        self.ring = KeyRing([vault])
        self.active = key_id(vault)
        self.now = 1800000000
        self.genesis = initialize_provider_policy(self.path, self.mfa, self.ring, key_id(vault), self.audit)
        self.store = self.reopen(self.genesis)
        self.store.register_tenant("DEMO-A")

    def reopen(self, checkpoint):
        return ProviderPolicyStore(self.path, self.mfa, self.ring, self.audit,
                                   checkpoint, clock=lambda: self.now)

    def account(self, tenant="DEMO-A", user="DEMO-ADMIN", role="administrador", modules=("inteligencia",)):
        password = secrets.token_urlsafe(32)
        e = self.store.provision(tenant, user, role, password, modules)
        seed = base64.b32decode(e.manual_seed)
        self.store.activate(tenant, user, password, totp_at(seed, self.now // STEP))
        self.now += STEP
        return self.store.login(tenant, user, password, totp_at(seed, self.now // STEP))

    def configure(self, token):
        return self.store.configure_provider(token, True)

    def execute(self, token, provider=LOCAL, topic="qualidade"):
        return self.store.query_topic(token, provider, topic)

    def rows(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(statement, args).fetchall()

    def edit(self, statement, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(statement, args)

    def test_default_denies_even_admin(self):
        token = self.account()
        self.assertFalse(self.store.provider_policy(token)["habilitado"])
        with patch("app.provider_policy.answer_query") as gateway, self.assertRaises(Forbidden):
            self.execute(token)
        gateway.assert_not_called()

    def test_admin_enable_disable_and_local_result(self):
        t = self.account()
        self.assertTrue(self.configure(t)["habilitado"])
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            result = self.execute(t)
        self.assertEqual(result["provedor"], LOCAL)
        self.assertFalse(result["conexao_externa"])
        self.assertFalse(result["geracao_llm"])
        self.assertFalse(result["acao_autorizada"])
        self.assertTrue(result["revisao_humana"])
        self.assertGreater(len(result["fontes"]), 0)
        self.assertFalse(self.store.configure_provider(t, False)["habilitado"])
        with self.assertRaises(Forbidden):
            self.execute(t)

    def test_non_admin_and_missing_grants_cannot_enable(self):
        reader = self.account(user="DEMO-READER", role="leitor")
        admin = self.account(user="DEMO-NOGRANT", modules=())
        for token in (reader, admin):
            with self.subTest(), self.assertRaises(Forbidden):
                self.configure(token)
        with self.assertRaises(Forbidden):
            self.store.provider_policy(admin)

    def test_reader_can_query_only_when_authorized(self):
        admin = self.account()
        reader = self.account(user="DEMO-READER", role="leitor")
        with self.assertRaises(Forbidden):
            self.execute(reader)
        self.configure(admin)
        self.assertEqual(self.execute(reader)["tema"], "qualidade")
        with self.assertRaises(Forbidden):
            self.store.configure_provider(reader, False)

    def test_external_and_unknown_provider_never_called(self):
        token = self.account()
        self.configure(token)
        with patch("app.provider_policy.answer_query") as gateway:
            for provider in ("openai", "anthropic", "external", "https://example.invalid", None, {}):
                with self.subTest(provider=provider), self.assertRaises(Forbidden):
                    self.execute(token, provider)
            gateway.assert_not_called()
        # Denial logs record only fixed events, not caller-supplied names/URLs.
        self.assertNotIn("example.invalid", str(self.rows("SELECT event FROM identity_audit")))

    def test_only_fixed_topics_and_boolean_policy(self):
        token = self.account()
        with self.assertRaises(Forbidden):
            self.store.configure_provider(token, "true")
        self.configure(token)
        with patch("app.provider_policy.answer_query") as gateway:
            for topic in ("raw prompt not allowed", {}, "QUALIDADE", None):
                with self.subTest(), self.assertRaises(Forbidden):
                    self.execute(token, topic=topic)
            gateway.assert_not_called()

    def test_all_topics_return_curated_sources(self):
        for topic in TOPICS:
            with self.subTest(topic=topic):
                result = _local_topic(topic)
                self.assertEqual(result["tema"], topic)
                self.assertTrue(result["fontes"])

    def test_tenant_isolation_and_distinct_quotas(self):
        a = self.account()
        self.store.register_tenant("DEMO-B")
        b = self.account(tenant="DEMO-B")
        self.configure(a)
        with self.assertRaises(Forbidden):
            self.execute(b)
        self.configure(b)
        self.execute(a)
        self.assertEqual(self.store.provider_policy(a)["saldo_empresa"], 19)
        self.assertEqual(self.store.provider_policy(b)["saldo_empresa"], 20)

    def test_quota_user_and_tenant_limits(self):
        a = self.account()
        b = self.account(user="DEMO-BUSER", role="leitor")
        self.configure(a)
        with patch("app.provider_policy.TENANT_DAILY_LIMIT", 2), patch("app.provider_policy.USER_DAILY_LIMIT", 1):
            self.execute(a)
            with self.assertRaises(Limited):
                self.execute(a)
            self.execute(b)
            with self.assertRaises(Limited):
                self.execute(b)
            self.assertEqual(self.store.provider_policy(a)["saldo_empresa"], 0)

    def test_quota_persist_restart_and_toggle_does_not_reset(self):
        t = self.account()
        self.configure(t)
        self.execute(t)
        self.store = self.reopen(self.store.checkpoint)
        self.store.configure_provider(t, False)
        self.configure(t)
        self.assertEqual(self.store.provider_policy(t)["saldo_usuario"], 4)

    def test_utc_day_boundary_and_clock_rollback(self):
        # Provision shortly before a UTC day boundary.
        self.now = ((self.now // 86400) + 1) * 86400 - 300
        # Existing registered tenant was created earlier than new timestamp.
        t = self.account()
        self.configure(t)
        self.execute(t)
        self.now = ((self.now // 86400) + 1) * 86400 + 10
        self.assertEqual(self.store.provider_policy(t)["saldo_usuario"], 5)
        self.execute(t)
        self.now -= 60
        with self.assertRaises(Unavailable):
            self.store.provider_policy(t)

    def test_concurrent_quota_serialised(self):
        t = self.account()
        self.configure(t)
        def attempt(_):
            try:
                self.execute(t)
                return True
            except Limited:
                return False
        with patch("app.provider_policy.USER_DAILY_LIMIT", 1):
            with ThreadPoolExecutor(max_workers=2) as pool:
                self.assertEqual(sorted(pool.map(attempt, range(2))), [False, True])

    def test_provider_error_charges_quota_without_raw_error(self):
        t = self.account()
        self.configure(t)
        with patch("app.provider_policy.answer_query", side_effect=RuntimeError("private error marker")):
            with self.assertRaises(Unavailable):
                self.execute(t)
        self.assertEqual(self.store.provider_policy(t)["saldo_usuario"], 4)
        self.assertNotIn("private error marker", str(self.rows("SELECT event FROM identity_audit")))
        self.assertTrue(any("provider_failed" in row[0] for row in self.rows("SELECT event FROM identity_audit")))

    def test_invalid_evidence_never_returned(self):
        t = self.account()
        self.configure(t)
        fake = {"saida_bloqueada": False, "saida_mascarada": False, "fallback": False,
                "metodo": "extrativo_local", "fontes": [{"fonte": "KB-001", "trecho": "unverified"}]}
        with patch("app.provider_policy.answer_query", return_value=fake), self.assertRaises(Unavailable):
            self.execute(t)
        self.assertEqual(self.store.provider_policy(t)["saldo_usuario"], 4)

    def test_revocation_and_tenant_suspension(self):
        t = self.account()
        self.configure(t)
        self.store.transition_tenant("DEMO-A", "suspended")
        with self.assertRaises(Denied):
            self.execute(t)
        with self.assertRaises(Denied):
            self.store.provider_policy(t)
        with self.assertRaises(Denied):
            self.configure(t)

    def test_resume_requires_explicit_provider_reapproval(self):
        password = secrets.token_urlsafe(32)
        e = self.store.provision("DEMO-A", "DEMO-ADMIN", "administrador", password, ("inteligencia",))
        seed = base64.b32decode(e.manual_seed)
        self.store.activate("DEMO-A", "DEMO-ADMIN", password, totp_at(seed, self.now // STEP))
        self.now += STEP
        t = self.store.login("DEMO-A", "DEMO-ADMIN", password, totp_at(seed, self.now // STEP))
        self.configure(t)
        self.execute(t)
        self.store.transition_tenant("DEMO-A", "suspended")
        self.store.transition_tenant("DEMO-A", "active")
        self.now += STEP
        fresh = self.store.login("DEMO-A", "DEMO-ADMIN", password, totp_at(seed, self.now // STEP))
        self.assertFalse(self.store.provider_policy(fresh)["habilitado"])
        self.assertEqual(self.store.provider_policy(fresh)["saldo_usuario"], 4)
        self.configure(fresh)
        self.assertTrue(self.store.provider_policy(fresh)["habilitado"])

    def test_schema_version_relabel_does_not_adopt_prior_chain(self):
        other = self.path.with_name("prior.sqlite")
        anchor = initialize_audited_vault(other, self.mfa, self.ring, self.active, self.audit)
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("PRAGMA user_version=7")
        with self.assertRaises(Unavailable):
            ProviderPolicyStore(other, self.mfa, self.ring, self.audit, anchor).verify_integrity()

    def test_authenticated_policy_tamper_denies_execution(self):
        t = self.account()
        self.configure(t)
        self.edit("UPDATE identity_audit SET event='rbac:inteligencia:provider_disabled' WHERE event='rbac:inteligencia:provider_enabled'")
        with patch("app.provider_policy.answer_query") as gateway, self.assertRaises(Unavailable):
            self.execute(t)
        gateway.assert_not_called()

    def test_policy_audit_failure_rolls_back_and_never_enables(self):
        t = self.account()
        checkpoint = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.configure(t)
        self.assertEqual(self.store.checkpoint, checkpoint)
        self.assertFalse(self.store.provider_policy(t)["habilitado"])

    def test_audit_failure_never_returns_local_response(self):
        t = self.account()
        self.configure(t)
        checkpoint = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.execute(t)
        self.assertEqual(self.store.checkpoint, checkpoint)
        self.assertEqual(self.store.provider_policy(t)["saldo_usuario"], 5)

    def test_earlier_schemas_are_not_compatible(self):
        for store in (VaultStore(self.path, self.mfa, self.ring),
                      AuditedVaultStore(self.path, self.mfa, self.ring, self.audit, self.store.checkpoint)):
            with self.subTest(), self.assertRaises(Unavailable):
                store.register_tenant("DEMO-Z")


if __name__ == "__main__":
    unittest.main()
