"""IND29-A privacy tests on disposable synthetic SQLite, MFA and audit chain."""
import base64
from contextlib import closing
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.ai_secure_boundary import SecureBoundaryStore, initialize_secure_boundary
from app.identity import Forbidden, Denied, Unavailable
from app.identity_mfa import STEP, totp_at
from app.privacy_controls import PrivacyStore, initialize_privacy, TTL, VERSION
from app.secret_vault import KeyRing, key_id


class PrivacyTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "privacy.sqlite"
        self.mfa, self.audit, vault = (secrets.token_bytes(32) for _ in range(3))
        self.ring = KeyRing([vault])
        self.active = key_id(vault)
        self.now = 1800000000
        self.genesis = initialize_privacy(self.path, self.mfa, self.ring, self.active, self.audit)
        self.store = self.reopen(self.genesis)
        self.store.register_tenant("DEMO-A")

    def reopen(self, checkpoint):
        return PrivacyStore(self.path, self.mfa, self.ring, self.audit, checkpoint, clock=lambda: self.now)

    def account(self, tenant="DEMO-A", user="DEMO-USER", role="analista", modules=("estoque",)):
        password = secrets.token_urlsafe(32)
        enrollment = self.store.provision(tenant, user, role, password, modules)
        seed = base64.b32decode(enrollment.manual_seed)
        self.store.activate(tenant, user, password, totp_at(seed, self.now // STEP))
        self.now += STEP
        return self.store.login(tenant, user, password, totp_at(seed, self.now // STEP)), password, seed

    def relogin(self, password, seed, tenant="DEMO-A", user="DEMO-USER"):
        return self.store.login(tenant, user, password, totp_at(seed, self.now // STEP))

    def rows(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(sql, args).fetchall()

    def edit(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql, args)

    def setup_preferences(self, token, locale="pt-BR", layout="padrao"):
        self.store.set_consent(token, VERSION, True)
        return self.store.save_preferences(token, locale, layout)

    def test_default_no_consent_and_no_optional_data(self):
        t, _, _ = self.account()
        self.assertFalse(self.store.consent_notice(t)["consentido"])
        self.assertIsNone(self.store.read_preferences(t))
        with self.assertRaises(Forbidden):
            self.store.save_preferences(t, "pt-BR", "padrao")
        self.assertEqual(self.rows("SELECT * FROM privacy_preferences"), [])

    def test_version_and_explicit_boolean(self):
        t, _, _ = self.account()
        for version, enabled in (("0", True), (VERSION, "true"), (VERSION, 1), (None, True)):
            with self.subTest(), self.assertRaises(Forbidden):
                self.store.set_consent(t, version, enabled)
        self.assertFalse(self.store.consent_notice(t)["consentido"])

    def test_opt_in_persist_restart_and_change(self):
        t, _, _ = self.account()
        original = self.setup_preferences(t)
        self.store = self.reopen(self.store.checkpoint)
        self.assertEqual(self.store.read_preferences(t), original)
        revised = self.store.save_preferences(t, "en-US", "compacto")
        self.assertEqual(self.store.read_preferences(t), revised)

    def test_withdrawal_deletes_and_prevents_new_save(self):
        t, _, _ = self.account()
        self.setup_preferences(t)
        self.store.set_consent(t, VERSION, False)
        self.assertIsNone(self.store.read_preferences(t))
        self.assertFalse(self.store.consent_notice(t)["consentido"])
        with self.assertRaises(Forbidden):
            self.store.save_preferences(t, "en-US", "compacto")
        self.assertEqual(self.rows("SELECT * FROM privacy_preferences"), [])
        self.store.set_consent(t, VERSION, True)
        self.assertIsNone(self.store.read_preferences(t))

    def test_no_free_form_data(self):
        t, _, _ = self.account()
        self.store.set_consent(t, VERSION, True)
        for locale, layout in (("pessoa@example.invalid", "padrao"), ("pt-BR", "private note"),
                               (None, "padrao"), ("pt-BR", {})):
            with self.subTest(), self.assertRaises(Forbidden):
                self.store.save_preferences(t, locale, layout)
        self.assertEqual(self.rows("SELECT * FROM privacy_preferences"), [])

    def test_delete_only_own_and_preserve_consent(self):
        a, _, _ = self.account()
        self.store.register_tenant("DEMO-B")
        b, _, _ = self.account("DEMO-B")
        self.setup_preferences(a)
        self.setup_preferences(b, "en-US", "compacto")
        self.assertEqual(self.store.delete_preferences(a)["excluidos"], 1)
        self.assertIsNone(self.store.read_preferences(a))
        self.assertEqual(self.store.read_preferences(b)["idioma"], "en-US")
        self.assertTrue(self.store.consent_notice(a)["consentido"])
        self.assertEqual(self.store.delete_preferences(a)["excluidos"], 0)

    def test_expiry_on_read_and_consent_preserved(self):
        t, pw, seed = self.account()
        prefs = self.setup_preferences(t)
        self.now = prefs["expira_unix"]
        t = self.relogin(pw, seed)
        self.assertIsNone(self.store.read_preferences(t))
        self.assertTrue(self.store.consent_notice(t)["consentido"])
        self.assertEqual(self.rows("SELECT * FROM privacy_preferences"), [])

    def test_operator_purge_only_expired_rows(self):
        a, _, _ = self.account()
        first = self.setup_preferences(a)
        self.now += 86400
        b, _, _ = self.account(user="DEMO-OTHER")
        self.setup_preferences(b)
        self.now = first["expira_unix"]
        self.assertEqual(self.store.purge_expired(), {"excluidos": 1})
        self.assertEqual(self.rows("SELECT username FROM privacy_preferences"), [("DEMO-OTHER",)])

    def test_export_own_records_and_no_other_identities_or_secrets(self):
        a, pw, seed = self.account()
        reviewer, _, _ = self.account(user="DEMO-REVIEWER", role="gestor")
        other, _, _ = self.account(user="DEMO-OTHER")
        record = self.store.create_record(a, "estoque")["id"]
        self.store.submit_record(a, "estoque", record)
        self.store.review_record(reviewer, "estoque", record, "validado_demo")
        other_id = self.store.create_record(other, "estoque")["id"]
        self.setup_preferences(a)
        output = self.store.export_my_data(a)
        self.assertEqual([r["id"] for r in output["registros_autoria_propria"]], [record])
        self.assertEqual(output["preferencias"]["idioma"], "pt-BR")
        raw = json.dumps(output)
        for marker in (pw, a, seed.hex(), other_id, "DEMO-REVIEWER", "DEMO-OTHER", "password_hash", "digest", "salt"):
            self.assertNotIn(marker, raw)

    def test_cross_tenant_export_and_same_username(self):
        a, _, _ = self.account()
        self.store.register_tenant("DEMO-B")
        b, _, _ = self.account("DEMO-B")
        a_record = self.store.create_record(a, "estoque")["id"]
        b_record = self.store.create_record(b, "estoque")["id"]
        self.assertEqual([r["id"] for r in self.store.export_my_data(a)["registros_autoria_propria"]], [a_record])
        self.assertEqual([r["id"] for r in self.store.export_my_data(b)["registros_autoria_propria"]], [b_record])

    def test_suspension_blocks_privacy_access(self):
        t, _, _ = self.account()
        self.setup_preferences(t)
        self.store.transition_tenant("DEMO-A", "suspended")
        for action in (lambda: self.store.export_my_data(t), lambda: self.store.read_preferences(t),
                       lambda: self.store.delete_preferences(t), lambda: self.store.set_consent(t, VERSION, False)):
            with self.subTest(), self.assertRaises(Denied):
                action()

    def test_tenant_retirement_and_disable_purge(self):
        a, _, _ = self.account()
        b, _, _ = self.account(user="DEMO-OTHER")
        self.setup_preferences(a)
        self.setup_preferences(b)
        self.store.disable("DEMO-A", "DEMO-OTHER")
        self.assertEqual(self.rows("SELECT username FROM privacy_preferences"), [("DEMO-USER",)])
        self.store.transition_tenant("DEMO-A", "retired")
        self.assertEqual(self.rows("SELECT * FROM privacy_preferences"), [])
        self.store.verify_integrity()

    def test_tampered_preferences_block_access(self):
        t, _, _ = self.account()
        self.setup_preferences(t)
        self.edit("UPDATE privacy_preferences SET locale='en-US'")
        with self.assertRaises(Unavailable):
            self.store.export_my_data(t)

    def test_unlogged_deletion_detected(self):
        t, _, _ = self.account()
        self.setup_preferences(t)
        self.edit("DELETE FROM privacy_preferences")
        with self.assertRaises(Unavailable):
            self.store.verify_integrity()

    def test_rollback_old_signed_row_detected(self):
        t, _, _ = self.account()
        self.setup_preferences(t)
        old = self.rows("SELECT * FROM privacy_preferences")[0]
        self.store.save_preferences(t, "en-US", "compacto")
        self.edit("DELETE FROM privacy_preferences")
        self.edit("INSERT INTO privacy_preferences VALUES(?,?,?,?,?,?,?,?)", old)
        with self.assertRaises(Unavailable):
            self.store.verify_integrity()

    def test_failed_audit_rolls_back_withdrawal_and_delete(self):
        t, _, _ = self.account()
        original = self.setup_preferences(t)
        anchor = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        for action in (lambda: self.store.set_consent(t, VERSION, False), lambda: self.store.delete_preferences(t)):
            with self.subTest(), self.assertRaises(Unavailable):
                action()
        self.assertEqual(self.store.checkpoint, anchor)
        self.assertEqual(self.store.read_preferences(t), original)
        self.assertTrue(self.store.consent_notice(t)["consentido"])

    def test_export_not_returned_on_audit_failure(self):
        t, _, _ = self.account()
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.store.export_my_data(t)

    def test_close_requires_explicit_confirmation_and_fresh_factor(self):
        t, pw, seed = self.account()
        self.setup_preferences(t)
        used = totp_at(seed, self.now // STEP)
        with self.assertRaises(Forbidden):
            self.store.close_my_account(t, False, pw, used)
        with self.assertRaises(Denied):
            self.store.close_my_account(t, True, pw, used)
        self.now += STEP
        with self.assertRaises(Denied):
            self.store.close_my_account(t, True, secrets.token_urlsafe(32), totp_at(seed, self.now // STEP))
        self.assertIsNotNone(self.store.read_preferences(t))

    def test_self_close_revokes_and_only_purges_own_optional_data(self):
        t, pw, seed = self.account()
        other, _, _ = self.account(user="DEMO-OTHER")
        self.setup_preferences(t)
        self.setup_preferences(other)
        self.store.create_record(t, "estoque")
        old_hash = self.rows("SELECT password_hash FROM identities WHERE username='DEMO-USER'")[0][0]
        self.now += STEP
        result = self.store.close_my_account(t, True, pw, totp_at(seed, self.now // STEP))
        self.assertTrue(result["identidade_e_auditoria_retidas"])
        self.assertEqual(self.rows("SELECT username FROM privacy_preferences"), [("DEMO-OTHER",)])
        self.assertEqual(self.rows("SELECT count(*) FROM synthetic_records"), [(1,)])
        self.assertNotEqual(self.rows("SELECT password_hash FROM identities WHERE username='DEMO-USER'")[0][0], old_hash)
        for table in ("sessions", "login_codes", "mfa_factors", "module_grants"):
            self.assertEqual(self.rows(f"SELECT count(*) FROM {table} WHERE username='DEMO-USER'"), [(0,)])
        with self.assertRaises(Denied):
            self.store.export_my_data(t)
        self.assertIsNotNone(self.store.read_preferences(other))

    def test_closure_audit_failure_rolls_back_account(self):
        t, pw, seed = self.account()
        self.setup_preferences(t)
        self.now += STEP
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        anchor = self.store.checkpoint
        with self.assertRaises(Unavailable):
            self.store.close_my_account(t, True, pw, totp_at(seed, self.now // STEP))
        self.assertEqual(self.store.checkpoint, anchor)
        self.assertTrue(self.store.whoami(t)["mfa_verified"])
        self.assertIsNotNone(self.store.read_preferences(t))

    def test_schema8_relabel_does_not_adopt(self):
        old = SecureBoundaryStore(self.path, self.mfa, self.ring, self.audit, self.store.checkpoint)
        with self.assertRaises(Unavailable):
            old.verify_integrity()
        other = self.path.with_name("prior.sqlite")
        checkpoint = initialize_secure_boundary(other, self.mfa, self.ring, self.active, self.audit)
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("PRAGMA user_version=9")
        with self.assertRaises(Unavailable):
            PrivacyStore(other, self.mfa, self.ring, self.audit, checkpoint).verify_integrity()


if __name__ == "__main__":
    unittest.main()
