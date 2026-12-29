"""Synthetic-only encryption, key rotation and authorisation tests."""
import base64
from contextlib import closing
import os
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
from concurrent.futures import ThreadPoolExecutor
import unittest
from unittest.mock import patch

from app.identity import Denied, Forbidden, Limited, Unavailable
from app.identity_mfa import STEP, totp_at
from app.identity_zero_trust import ZeroTrustStore, initialize_zero_trust
from app.secret_vault import KeyRing, VaultStore, initialize_vault, key_id
from app.vault_key_files import generate_key_file, load_key_ring


class VaultTests(unittest.TestCase):
    def setUp(self):
        temp = TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path = Path(temp.name) / "vault.sqlite"
        self.mfa = secrets.token_bytes(32)
        self.k1, self.k2 = secrets.token_bytes(32), secrets.token_bytes(32)
        self.id1, self.id2 = key_id(self.k1), key_id(self.k2)
        self.ring = KeyRing([self.k1, self.k2])
        self.now = 1_800_000_000
        self.challenge = secrets.token_bytes(32)
        initialize_vault(self.path, self.mfa, self.ring, self.id1)
        self.store = self.reopen()
        for tenant in ("DEMO-A", "DEMO-B"):
            self.store.register_tenant(tenant)

    def reopen(self, ring=None):
        return VaultStore(self.path, self.mfa, ring or self.ring, clock=lambda: self.now)

    def account(self, tenant="DEMO-A", role="administrador", modules=("erp",), name="DEMO-USER"):
        pw = secrets.token_urlsafe(32)
        e = self.store.provision(tenant, name, role, pw, modules)
        seed = base64.b32decode(e.manual_seed)
        self.store.activate(tenant, name, pw, totp_at(seed, self.now // STEP))
        self.now += STEP
        return self.store.login(tenant, name, pw, totp_at(seed, self.now // STEP))

    def rows(self):
        with closing(sqlite3.connect(self.path)) as db:
            return db.execute("SELECT * FROM vault_records ORDER BY tenant,purpose").fetchall()

    def test_ciphertext_only_and_restart(self):
        # Only the generated 32-byte credential is deterministic in this fixture.
        payload = secrets.token_bytes(32)
        with patch("app.secret_vault.secrets.token_bytes", side_effect=lambda n:
                   payload if n == 32 else os.urandom(n)):
            self.assertEqual(self.store.provision_demo("DEMO-A", "erp")["generation"], 1)
        token = self.account()
        proof = self.store.demo_proof(token, "erp", self.challenge)
        self.assertEqual(self.reopen().demo_proof(token, "erp", self.challenge), proof)
        self.assertEqual(len(proof), 32)
        self.assertNotIn(payload, self.path.read_bytes())
        self.assertNotIn(self.k1, self.path.read_bytes())
        self.assertNotIn(self.k2, self.path.read_bytes())
        self.assertEqual(len(self.rows()[0][-1]), 48)
        audit = self.store.module_audit(token, "erp")["eventos"]
        self.assertTrue(any("vault_proof_allowed" in r["evento"] for r in audit))
        self.assertNotIn(payload.hex(), str(audit))
        self.assertNotIn(proof.hex(), str(audit))

    def test_role_grant_tenant_and_revocation(self):
        self.store.provision_demo("DEMO-A", "erp")
        admin = self.account()
        reader = self.account(role="leitor", name="DEMO-READER")
        ungranted = self.account(modules=(), name="DEMO-NOGRANT")
        other = self.account(tenant="DEMO-B")
        for token in (reader, ungranted, other):
            with self.assertRaises(Forbidden):
                self.store.demo_proof(token, "erp", self.challenge)
        with self.assertRaises(Forbidden):
            self.store.demo_proof(admin, "automacao", self.challenge)
        self.store.provision_demo("DEMO-B", "erp")
        self.assertNotEqual(self.store.demo_proof(admin, "erp", self.challenge),
                            self.store.demo_proof(other, "erp", self.challenge))
        self.store.set_scope("DEMO-A", "DEMO-USER", "administrador", ())
        with self.assertRaises(Denied):
            self.store.demo_proof(admin, "erp", self.challenge)
        self.store.transition_tenant("DEMO-B", "suspended")
        with self.assertRaises(Denied):
            self.store.demo_proof(other, "erp", self.challenge)
        with self.assertRaises(Denied):
            self.store.provision_demo("DEMO-B", "erp", replace=True)

    def test_rotation_preserves_proof_and_rejects_old_key(self):
        self.store.provision_demo("DEMO-A", "erp")
        self.store.provision_demo("DEMO-B", "automacao")
        token = self.account()
        proof = self.store.demo_proof(token, "erp", self.challenge)
        before = self.rows()
        self.store.transition_tenant("DEMO-B", "retired")
        self.assertEqual(self.store.rotate_key(self.id2)["rotated_records"], 2)
        after = self.rows()
        self.assertEqual([r[:3] for r in after], [r[:3] for r in before])
        self.assertTrue(all(r[3] == self.id2 for r in after))
        self.assertTrue(all(a[-1] != b[-1] for a, b in zip(before, after)))
        self.assertEqual(self.reopen(KeyRing([self.k2])).demo_proof(token, "erp", self.challenge), proof)
        with self.assertRaises(Unavailable):
            self.reopen(KeyRing([self.k1])).demo_proof(token, "erp", self.challenge)
        with self.assertRaises(Forbidden):
            self.store.rotate_key(self.id1)

    def test_secret_replacement_changes_proof_and_version(self):
        token = self.account()
        self.store.provision_demo("DEMO-A", "erp")
        proof = self.store.demo_proof(token, "erp", self.challenge)
        with self.assertRaises(Forbidden):
            self.store.provision_demo("DEMO-A", "erp")
        self.assertEqual(self.store.provision_demo("DEMO-A", "erp", replace=True)["generation"], 2)
        self.assertNotEqual(proof, self.store.demo_proof(token, "erp", self.challenge))
        with self.assertRaises(Forbidden):
            self.store.provision_demo("DEMO-A", "automacao", replace=True)

    def test_tamper_and_atomic_rotation(self):
        self.store.provision_demo("DEMO-A", "erp")
        self.store.provision_demo("DEMO-B", "erp")
        token = self.account(tenant="DEMO-B")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE vault_records SET ciphertext=? WHERE tenant='DEMO-B'", (os.urandom(48),))
        before = self.rows()
        with self.assertRaises(Unavailable):
            self.store.demo_proof(token, "erp", self.challenge)
        with self.assertRaises(Unavailable):
            self.store.provision_demo("DEMO-B", "erp", replace=True)
        with self.assertRaises(Unavailable):
            self.store.rotate_key(self.id2)
        self.assertEqual(self.rows(), before)
        with self.store._transaction() as db:
            self.assertEqual(db.execute("SELECT active_key FROM vault_config").fetchone()[0], self.id1)
            self.assertEqual(db.execute("SELECT count(*) FROM vault_keys").fetchone()[0], 1)
            self.assertEqual(db.execute("SELECT count(*) FROM vault_nonces").fetchone()[0], 2)

    def test_cross_tenant_ciphertext_copy_fails(self):
        self.store.provision_demo("DEMO-A", "erp")
        self.store.provision_demo("DEMO-B", "erp")
        token = self.account(tenant="DEMO-B")
        row = self.rows()[0]
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE vault_records SET nonce=?,ciphertext=? WHERE tenant='DEMO-B'", row[-2:])
        with self.assertRaises(Unavailable):
            self.store.demo_proof(token, "erp", self.challenge)

    def test_generation_and_purpose_are_authenticated(self):
        token = self.account(modules=("erp", "automacao"))
        self.store.provision_demo("DEMO-A", "erp")
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE vault_records SET generation=2")
        with self.assertRaises(Unavailable):
            self.store.demo_proof(token, "erp", self.challenge)
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE vault_records SET generation=1,purpose='automacao'")
        with self.assertRaises(Unavailable):
            self.store.demo_proof(token, "automacao", self.challenge)

    def test_audit_failure_rolls_back_and_nonce_collision_rejected(self):
        self.store.provision_demo("DEMO-A", "erp")
        before = self.rows()
        with patch.object(self.store, "_audit", side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.store.rotate_key(self.id2)
        self.assertEqual(self.rows(), before)
        with patch("app.secret_vault.secrets.token_bytes", side_effect=lambda n:
                   before[0][-2] if n == 12 else os.urandom(n)):
            with self.assertRaises(Unavailable):
                self.store.provision_demo("DEMO-A", "erp", replace=True)
        self.assertEqual(self.rows(), before)
        self.assertEqual(self.store.rotate_key(self.id2)["rotated_records"], 1)

    def test_concurrent_rotation_one_winner(self):
        self.store.provision_demo("DEMO-A", "erp")
        def attempt():
            try:
                return self.reopen().rotate_key(self.id2)["rotated_records"]
            except Forbidden:
                return 0
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(lambda _: attempt(), range(2))), [0, 1])

    def test_limits_and_wrong_schema_fail_closed(self):
        with patch("app.secret_vault.MAX_NONCES", 0), self.assertRaises(Limited):
            self.store.provision_demo("DEMO-A", "erp")
        self.assertEqual(self.rows(), [])
        with self.assertRaises(Unavailable):
            ZeroTrustStore(self.path, self.mfa).register_tenant("DEMO-X")
        alternate = self.path.with_name("zt.sqlite")
        initialize_zero_trust(alternate, self.mfa)
        original = alternate.read_bytes()
        with self.assertRaises(Unavailable):
            VaultStore(alternate, self.mfa, self.ring).register_tenant("DEMO-Y")
        with self.assertRaises(FileExistsError):
            initialize_vault(alternate, self.mfa, self.ring, self.id1)
        self.assertEqual(alternate.read_bytes(), original)
        with self.assertRaises(Unavailable):
            VaultStore(self.path, self.mfa, KeyRing([self.mfa]))

    def test_cross_database_context_authentication(self):
        self.store.provision_demo("DEMO-A", "erp")
        token = self.account()
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE vault_config SET instance=?", (os.urandom(16),))
        with self.assertRaises(Unavailable):
            self.store.demo_proof(token, "erp", self.challenge)

    def test_invalid_input_and_unknown_tenant(self):
        for purpose in ("unknown", None, [], "ERP"):
            with self.subTest(purpose=purpose), self.assertRaises(Forbidden):
                self.store.provision_demo("DEMO-A", purpose)
        with self.assertRaises(ValueError):
            self.store.provision_demo("REAL", "erp")
        with self.assertRaises(Denied):
            self.store.provision_demo("DEMO-Z", "erp")
        with self.assertRaises(Forbidden):
            self.store.demo_proof(None, "erp", b"wrong")
        self.assertEqual(self.rows(), [])
        self.assertEqual(repr(self.ring), "<KeyRing redacted>")


class CustodyTests(unittest.TestCase):
    def test_platform_custody_and_restart(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            if os.name != "posix":
                with self.assertRaises(Unavailable):
                    generate_key_file(directory)
                with self.assertRaises(Unavailable):
                    load_key_ring(directory, [key_id(os.urandom(32))])
                return
            directory.chmod(0o700)
            first = generate_key_file(directory)
            second = generate_key_file(directory)
            self.assertNotEqual(first, second)
            ring = load_key_ring(directory, [first, second])
            self.assertEqual(key_id(ring.get(first)), first)
            item = directory / (first + ".bin")
            self.assertEqual(item.stat().st_mode & 0o777, 0o600)
            item.chmod(0o644)
            with self.assertRaises(Unavailable):
                load_key_ring(directory, [first])
            item.chmod(0o600)
            alias = directory / (second + ".bin")
            alias.unlink()
            alias.symlink_to(item)
            with self.assertRaises(Unavailable):
                load_key_ring(directory, [second])
            alias.unlink()
            os.link(item, alias)
            with self.assertRaises(Unavailable):
                load_key_ring(directory, [first])
            alias.unlink()
            item.write_bytes(os.urandom(32))
            with self.assertRaises(Unavailable):
                load_key_ring(directory, [first])
            directory.chmod(0o755)
            with self.assertRaises(Unavailable):
                generate_key_file(directory)
            directory.chmod(0o700)

    def test_file_backed_rotation_and_missing_file(self):
        with TemporaryDirectory() as tmp:
            directory = Path(tmp).resolve()
            if os.name != "posix":
                with self.assertRaises(Unavailable):
                    generate_key_file(directory)
                return
            directory.chmod(0o700)
            first = generate_key_file(directory)
            second = generate_key_file(directory)
            ring = load_key_ring(directory, [first, second])
            path = directory / "isolated.sqlite"
            master = os.urandom(32)
            initialize_vault(path, master, ring, first)
            store = VaultStore(path, master, ring)
            store.register_tenant("DEMO-A")
            store.provision_demo("DEMO-A", "erp")
            store.rotate_key(second)
            # A fresh process can load just the active key. The test deletes
            # only a disposable old key, never a real key or backup.
            (directory / (first + ".bin")).unlink()
            reopened = VaultStore(path, master, load_key_ring(directory, [second]))
            reopened.provision_demo("DEMO-A", "erp", replace=True)
            with self.assertRaises(Unavailable):
                load_key_ring(directory, [first])



if __name__ == "__main__":
    unittest.main()
