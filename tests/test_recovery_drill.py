"""IND29-B synthetic backup drills; no hosted database, no live restore."""
import base64
from contextlib import closing
from dataclasses import replace
import hashlib
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.privacy_controls import PrivacyStore, initialize_privacy, VERSION
from app.recovery_drill import (
    RecoveryStore, initialize_recovery, restore_drill, backup_status,
    receipt_to_json, receipt_from_json, BackupReceipt, write_bundle, read_bundle,
)
from app.secret_vault import KeyRing, key_id


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name) / "source.sqlite"
        self.mfa, self.audit, self.backup, self.key1, self.key2 = (secrets.token_bytes(32) for _ in range(5))
        self.ring = KeyRing([self.key1, self.key2])
        self.active = key_id(self.key1)
        self.fresh = key_id(self.key2)
        self.now = 1800000000
        self.genesis = initialize_recovery(self.path, self.mfa, self.ring, self.active, self.audit)
        self.store = RecoveryStore(self.path, self.mfa, self.ring, self.audit,
                                   self.genesis, clock=lambda: self.now)
        self.store.register_tenant("DEMO-A")

    def account(self, role="administrador", modules=("erp",), user="DEMO-USER"):
        password = secrets.token_urlsafe(32)
        enrollment = self.store.provision("DEMO-A", user, role, password, modules)
        seed = base64.b32decode(enrollment.manual_seed)
        self.store.activate("DEMO-A", user, password, totp_at(seed, self.now // STEP))
        self.now += STEP
        return self.store.login("DEMO-A", user, password, totp_at(seed, self.now // STEP))

    def snapshot(self):
        return self.store.create_backup(self.backup)

    def restore(self, blob, receipt, **kwargs):
        args = dict(trusted_latest=self.store.checkpoint, backup_key=self.backup,
                    mfa=self.mfa, ring=self.ring, audit_key=self.audit,
                    new_vault_key=self.fresh, clock=lambda: self.now)
        args.update(kwargs)
        return restore_drill(blob, receipt, **args)

    def rows(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute(sql, args).fetchall()

    def edit(self, sql, args=()):
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute(sql, args)

    def test_snapshot_encrypted_and_checkpoint_matches_commit(self):
        blob, receipt = self.snapshot()
        self.assertEqual(receipt.checkpoint, self.store.checkpoint)
        self.assertEqual(receipt.ciphertext_sha256, hashlib.sha256(blob).hexdigest())
        self.assertFalse(blob.startswith(b"SQLite format 3"))
        self.assertNotIn(b"DEMO-A", blob)
        for key in (self.backup, self.audit, self.mfa, self.key1):
            self.assertNotIn(key, blob)
        self.assertEqual(self.rows("SELECT event FROM identity_audit ORDER BY id DESC LIMIT 1"),
                         [("backup_snapshot_sealed",)])

    def test_real_restore_sessions_vault_and_source_unchanged(self):
        t = self.account()
        self.store.provision_demo("DEMO-A", "erp")
        self.store.set_consent(t, VERSION, True)
        self.store.save_preferences(t, "pt-BR", "compacto")
        blob, receipt = self.snapshot()
        sessions = self.rows("SELECT digest FROM sessions")
        before = self.path.read_bytes()
        result = self.restore(blob, receipt)
        self.assertTrue(result["recuperabilidade_verificada"])
        self.assertTrue(result["copia_temporaria_removida"])
        self.assertEqual(result["sessoes_revogadas"], 1)
        self.assertEqual(result["registros_cofre_recriptografados"], 1)
        self.assertFalse(result["producao_autorizada"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.rows("SELECT digest FROM sessions"), sessions)
        self.assertEqual(self.store.checkpoint, receipt.checkpoint)

    def test_new_snapshot_unique_and_old_checkpoint_denied(self):
        first, old = self.snapshot()
        second, new = self.snapshot()
        self.assertNotEqual(old.snapshot_id, new.snapshot_id)
        self.assertNotEqual(first, second)
        with self.assertRaises(Unavailable):
            self.restore(first, old)
        self.assertTrue(self.restore(second, new)["integridade_auditoria"])

    def test_mutation_after_snapshot_refuses_restore_with_latest(self):
        blob, receipt = self.snapshot()
        self.store.register_tenant("DEMO-B")
        with self.assertRaises(Unavailable):
            self.restore(blob, receipt)

    def test_wrong_backup_key_and_key_separation(self):
        with self.assertRaises(Unavailable):
            self.store.create_backup(self.mfa)
        with self.assertRaises(Unavailable):
            self.store.create_backup(self.audit)
        with self.assertRaises(Unavailable):
            self.store.create_backup(self.key1)
        blob, receipt = self.snapshot()
        with self.assertRaises(Unavailable):
            self.restore(blob, receipt, backup_key=secrets.token_bytes(32))

    def test_ciphertext_corruption_even_with_recomputed_digest(self):
        blob, receipt = self.snapshot()
        altered = blob[:-1] + bytes([blob[-1] ^ 1])
        with self.assertRaises(Unavailable):
            self.restore(altered, receipt)
        forged = replace(receipt, ciphertext_sha256=hashlib.sha256(altered).hexdigest())
        with self.assertRaises(Unavailable):
            self.restore(altered, forged)

    def test_receipt_aad_tamper(self):
        blob, receipt = self.snapshot()
        for variation in (replace(receipt, created=receipt.created-1),
                          replace(receipt, snapshot_id=secrets.token_hex(16))):
            with self.subTest(), self.assertRaises(Unavailable):
                self.restore(blob, variation)

    def test_receipt_roundtrip_and_strict_parser(self):
        blob, receipt = self.snapshot()
        persisted = receipt_to_json(receipt)
        self.assertEqual(receipt_from_json(persisted), receipt)
        self.assertTrue(self.restore(blob, receipt_from_json(persisted))["recuperabilidade_verificada"])
        for raw in ("{}", '{"version":1,"version":1}', "a" * 4097, json.dumps({"extra": 1}), None):
            with self.subTest(), self.assertRaises(Unavailable):
                receipt_from_json(raw)

    def test_truncated_ciphertext_refused(self):
        blob, receipt = self.snapshot()
        with self.assertRaises(Unavailable):
            self.restore(blob[:-1], receipt)

    def test_freshness_monitor_only_metadata(self):
        _, receipt = self.snapshot()
        status = backup_status(receipt, self.store.checkpoint, self.now)
        self.assertTrue(status["checkpoint_atual"])
        self.assertTrue(status["meta_idade_atendida"])
        self.assertFalse(status["recuperabilidade_verificada"])
        status = backup_status(receipt, self.store.checkpoint, self.now + 86401)
        self.assertFalse(status["meta_idade_atendida"])
        with self.assertRaises(Unavailable):
            backup_status(receipt, self.store.checkpoint, self.now - 1)

    def test_old_snapshot_age_report_not_certification(self):
        blob, receipt = self.snapshot()
        self.now += 86401
        result = self.restore(blob, receipt)
        self.assertFalse(result["meta_idade_atendida"])
        self.assertTrue(result["recuperabilidade_verificada"])

    def test_historical_vault_key_refused(self):
        blob, receipt = self.snapshot()
        with self.assertRaises(Forbidden):
            self.restore(blob, receipt, new_vault_key=self.active)

    def test_missing_vault_key_refused(self):
        blob, receipt = self.snapshot()
        with self.assertRaises(Unavailable):
            self.restore(blob, receipt, new_vault_key=secrets.token_hex(16))

    def test_corrupt_audit_or_vault_refuses_backup(self):
        self.store.provision_demo("DEMO-A", "erp")
        self.edit("UPDATE vault_records SET ciphertext=zeroblob(length(ciphertext))")
        with self.assertRaises(Unavailable):
            self.snapshot()
        self.edit("UPDATE identity_audit SET event='tenant_retired_sessions_revoked' WHERE id=1")
        with self.assertRaises(Unavailable):
            self.snapshot()

    def test_audit_failure_no_encrypted_backup_returned(self):
        anchor = self.store.checkpoint
        self.edit("CREATE TRIGGER stop_tag BEFORE INSERT ON audit_chain_tags BEGIN SELECT RAISE(ABORT,'stop'); END")
        with self.assertRaises(Unavailable):
            self.snapshot()
        self.assertEqual(self.store.checkpoint, anchor)

    def test_size_cap_rolls_back(self):
        anchor = self.store.checkpoint
        with patch("app.recovery_drill.MAX_BYTES", 1), self.assertRaises(Unavailable):
            self.snapshot()
        self.assertEqual(self.store.checkpoint, anchor)

    def test_wal_mode_refused(self):
        self.edit("PRAGMA journal_mode=WAL")
        with self.assertRaises(Unavailable):
            self.snapshot()

    def test_restore_temp_cleanup_on_success_and_failure(self):
        blob, receipt = self.snapshot()
        created = []
        real = TemporaryDirectory
        def capture(*args, **kwargs):
            obj = real(*args, **kwargs)
            created.append(Path(obj.name))
            return obj
        with patch("app.recovery_drill.TemporaryDirectory", side_effect=capture):
            self.restore(blob, receipt)
            with self.assertRaises(Forbidden):
                self.restore(blob, receipt, new_vault_key=self.active)
        self.assertEqual(len(created), 2)
        self.assertTrue(all(not path.exists() for path in created))

    def test_no_network_during_snapshot_and_restore(self):
        with patch("socket.socket.connect", side_effect=AssertionError("network forbidden")):
            blob, receipt = self.snapshot()
            result = self.restore(blob, receipt)
        self.assertTrue(result["integridade_sqlite"])

    def test_persisted_bundle_roundtrip_and_no_overwrite(self):
        blob, receipt = self.snapshot()
        root = self.path.parent / "private"
        root.mkdir(mode=0o700)
        self.assertTrue(write_bundle(root, blob, receipt)["releitura_verificada"])
        with self.assertRaises(Unavailable):
            write_bundle(root, blob, receipt)
        saved_blob, saved_receipt = read_bundle(root, receipt.snapshot_id)
        self.assertEqual((saved_blob, saved_receipt), (blob, receipt))
        self.assertTrue(self.restore(saved_blob, saved_receipt)["recuperabilidade_verificada"])

    def test_incomplete_or_corrupt_bundle_denied(self):
        blob, receipt = self.snapshot()
        root = self.path.parent / "private"
        root.mkdir(mode=0o700)
        write_bundle(root, blob, receipt)
        path = root / receipt.snapshot_id / "snapshot.bin"
        path.write_bytes(blob[:-1])
        with self.assertRaises(Unavailable):
            read_bundle(root, receipt.snapshot_id)
        path.write_bytes(blob)
        (root / receipt.snapshot_id / "receipt.json").unlink()
        with self.assertRaises(Unavailable):
            read_bundle(root, receipt.snapshot_id)

    def test_bundle_path_constraints(self):
        blob, receipt = self.snapshot()
        root = self.path.parent / "private"
        root.mkdir(mode=0o700)
        with self.assertRaises(Unavailable):
            write_bundle(Path("relative"), blob, receipt)
        with self.assertRaises(Unavailable):
            read_bundle(root, "../source.sqlite")
        if __import__("os").name != "nt":
            root.chmod(0o755)
            with self.assertRaises(Unavailable):
                write_bundle(root, blob, receipt)

    def test_schema9_cannot_open_schema10_and_relabel_denied(self):
        old = PrivacyStore(self.path, self.mfa, self.ring, self.audit, self.store.checkpoint)
        with self.assertRaises(Unavailable):
            old.verify_integrity()
        other = self.path.with_name("prior.sqlite")
        anchor = initialize_privacy(other, self.mfa, self.ring, self.active, self.audit)
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("PRAGMA user_version=10")
        with self.assertRaises(Unavailable):
            RecoveryStore(other, self.mfa, self.ring, self.audit, anchor).verify_integrity()


if __name__ == "__main__":
    unittest.main()
