"""IND26 offline, synthetic-only vault. No HTTP, real credential or cloud mount."""
from contextlib import contextmanager
import hashlib
import hmac
import json
import secrets
from types import MappingProxyType

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from app.identity import Denied, Forbidden, Limited, Unavailable, _initialize, _validate_demo
from app.identity_mfa import _master_ok
from app.identity_zero_trust import ZeroTrustStore, ZT_TABLES, _configure_zero_trust

SCHEMA = 5
TABLES = ZT_TABLES | {"vault_config", "vault_keys", "vault_records", "vault_nonces"}
PURPOSES = frozenset({"erp", "automacao", "inteligencia"})
DOMAIN = b"QualityRPA/IND26/v1"
MAX_NONCES = 10000
MAX_KEYS = 64


def key_id(key):
    if type(key) is not bytes or len(key) != 32:
        raise Unavailable()
    return hashlib.sha256(DOMAIN + b"/key-id/" + key).hexdigest()[:32]


class KeyRing:
    """Explicit in-memory key ring; never stringify or serialise key material."""

    def __init__(self, keys):
        material = {}
        for key in keys:
            identifier = key_id(key)
            if identifier in material or len(material) >= MAX_KEYS:
                raise Unavailable()
            material[identifier] = key
        if not material:
            raise Unavailable()
        self._keys = MappingProxyType(material)

    def __repr__(self):
        return "<KeyRing redacted>"

    def get(self, identifier):
        try:
            return self._keys[identifier]
        except (KeyError, TypeError):
            raise Unavailable() from None

    def assert_separate(self, mfa_master):
        if any(hmac.compare_digest(k, mfa_master) for k in self._keys.values()):
            raise Unavailable()


def _validate_purpose(purpose):
    if not isinstance(purpose, str) or purpose not in PURPOSES:
        raise Forbidden()


def _configure(db, master, active):
    _configure_zero_trust(db, master)
    db.execute("""CREATE TABLE vault_keys (
        key_id TEXT PRIMARY KEY NOT NULL, activated INTEGER NOT NULL)""")
    db.execute("""CREATE TABLE vault_config (
        id INTEGER PRIMARY KEY CHECK(id=1), instance BLOB NOT NULL CHECK(length(instance)=16),
        active_key TEXT NOT NULL REFERENCES vault_keys(key_id))""")
    db.execute("""CREATE TABLE vault_nonces (
        key_id TEXT NOT NULL REFERENCES vault_keys(key_id),
        nonce BLOB NOT NULL CHECK(length(nonce)=12), PRIMARY KEY(key_id,nonce))""")
    db.execute("""CREATE TABLE vault_records (
        tenant TEXT NOT NULL REFERENCES tenants(tenant),
        purpose TEXT NOT NULL CHECK(purpose IN ('erp','automacao','inteligencia')),
        generation INTEGER NOT NULL CHECK(generation>=1),
        key_id TEXT NOT NULL, nonce BLOB NOT NULL,
        ciphertext BLOB NOT NULL CHECK(length(ciphertext)=48),
        PRIMARY KEY(tenant,purpose),
        FOREIGN KEY(key_id,nonce) REFERENCES vault_nonces(key_id,nonce))""")
    db.execute("INSERT INTO vault_keys VALUES(?,0)", (active,))
    db.execute("INSERT INTO vault_config VALUES(1,?,?)", (secrets.token_bytes(16), active))


def initialize_vault(path, mfa_master, ring, active):
    _master_ok(mfa_master)
    ring.assert_separate(mfa_master)
    ring.get(active)
    _initialize(path, SCHEMA, lambda db: _configure(db, mfa_master, active))


def _context(instance, tenant, purpose, generation, identifier):
    # Stable canonical encoding. Per-tenant/purpose key derivation plus
    # authenticated instance, tenant, purpose, generation and key version.
    context = json.dumps([instance.hex(), tenant, purpose], separators=(",", ":")).encode("ascii")
    aad = json.dumps([instance.hex(), tenant, purpose, generation, identifier],
                     separators=(",", ":")).encode("ascii")
    return context, DOMAIN + b"/aad/" + aad


def _cipher(ring, instance, tenant, purpose, generation, identifier):
    context, aad = _context(instance, tenant, purpose, generation, identifier)
    derived = HKDF(algorithm=hashes.SHA256(), length=32, salt=instance,
                   info=DOMAIN + b"/derive/" + context).derive(ring.get(identifier))
    return AESGCM(derived), aad


class VaultStore(ZeroTrustStore):
    schema_version = SCHEMA
    tables = TABLES

    def __init__(self, path, mfa_master, ring, **kwargs):
        super().__init__(path, mfa_master, **kwargs)
        ring.assert_separate(mfa_master)
        self._ring = ring

    def _config(self, db):
        row = db.execute("SELECT instance,active_key FROM vault_config WHERE id=1").fetchone()
        if not row or type(row["instance"]) is not bytes or len(row["instance"]) != 16:
            raise Unavailable()
        self._ring.get(row["active_key"])
        return row["instance"], row["active_key"]

    @contextmanager
    def _transaction(self):
        with super()._transaction() as db:
            self._config(db)
            yield db

    def _seal(self, db, instance, tenant, purpose, generation, identifier, payload):
        if db.execute("SELECT count(*) FROM vault_nonces").fetchone()[0] >= MAX_NONCES:
            raise Limited()
        # INSERT is atomic with the ciphertext. A collision fails closed.
        nonce = secrets.token_bytes(12)
        db.execute("INSERT INTO vault_nonces VALUES(?,?)", (identifier, nonce))
        cipher, aad = _cipher(self._ring, instance, tenant, purpose, generation, identifier)
        return nonce, cipher.encrypt(nonce, payload, aad)

    def _open(self, instance, row, active):
        if (row["key_id"] != active or type(row["nonce"]) is not bytes
                or type(row["ciphertext"]) is not bytes or len(row["nonce"]) != 12
                or len(row["ciphertext"]) != 48):
            raise Unavailable()
        try:
            cipher, aad = _cipher(self._ring, instance, row["tenant"], row["purpose"],
                                  row["generation"], row["key_id"])
            return cipher.decrypt(row["nonce"], row["ciphertext"], aad)
        except (InvalidTag, ValueError, TypeError, UnicodeError, AttributeError):
            raise Unavailable() from None

    def provision_demo(self, tenant, purpose, *, replace=False):
        """Offline operator generates random synthetic bytes, never caller plaintext."""
        _validate_demo(tenant)
        _validate_purpose(purpose)
        if type(replace) is not bool:
            raise ValueError("Explicit replace flag required")
        with self._transaction() as db:
            self._assert_active_tenant(db, tenant)
            instance, active = self._config(db)
            row = db.execute("SELECT * FROM vault_records WHERE tenant=? AND purpose=?",
                             (tenant, purpose)).fetchone()
            if bool(row) != replace:
                raise Forbidden()
            if row:
                self._open(instance, row, active)  # Do not silently overwrite tamper.
            generation = row["generation"] + 1 if row else 1
            nonce, ciphertext = self._seal(db, instance, tenant, purpose, generation,
                                           active, secrets.token_bytes(32))
            db.execute("""INSERT INTO vault_records VALUES(?,?,?,?,?,?)
                ON CONFLICT(tenant,purpose) DO UPDATE SET generation=excluded.generation,
                key_id=excluded.key_id,nonce=excluded.nonce,ciphertext=excluded.ciphertext""",
                       (tenant, purpose, generation, active, nonce, ciphertext))
            self._audit(db, self._now(), tenant, None,
                        "rbac:" + purpose + ":vault_" + ("replaced" if replace else "created"))
            return {"generation": generation, "synthetic": True}

    def demo_proof(self, token, purpose, challenge):
        """Internal test proof only. No public endpoint or raw secret return."""
        _validate_purpose(purpose)
        if type(challenge) is not bytes or len(challenge) != 32:
            raise Forbidden()
        proof = None
        with self._transaction() as db:
            now = self._now()
            p = self._principal(db, token, now, "modulos.consultar")
            grant = db.execute("""SELECT 1 FROM module_grants
                WHERE tenant=? AND username=? AND module=?""",
                               (p.tenant, p.user, purpose)).fetchone()
            if grant and p.role == "administrador":
                instance, active = self._config(db)
                row = db.execute("SELECT * FROM vault_records WHERE tenant=? AND purpose=?",
                                 (p.tenant, purpose)).fetchone()
                if row:
                    payload = self._open(instance, row, active)
                    proof = hmac.digest(payload, DOMAIN + b"/demo-proof/" + challenge, "sha256")
            self._audit(db, now, p.tenant, p.user, "rbac:" + purpose + ":vault_proof_" +
                        ("denied" if proof is None else "allowed"))
        if proof is None:
            raise Forbidden()
        return proof

    def rotate_key(self, new_key):
        """All rows (including suspended/retired tenants) rotated atomically."""
        with self._transaction() as db:
            instance, active = self._config(db)
            self._ring.get(new_key)
            if db.execute("SELECT 1 FROM vault_keys WHERE key_id=?", (new_key,)).fetchone():
                raise Forbidden()  # No reactivation or accidental rollback.
            if db.execute("SELECT count(*) FROM vault_keys").fetchone()[0] >= MAX_KEYS:
                raise Limited()
            now = self._now()
            db.execute("INSERT INTO vault_keys VALUES(?,?)", (new_key, now))
            rows = db.execute("SELECT * FROM vault_records ORDER BY tenant,purpose").fetchall()
            for row in rows:
                payload = self._open(instance, row, active)
                nonce, ciphertext = self._seal(db, instance, row["tenant"], row["purpose"],
                                               row["generation"], new_key, payload)
                db.execute("""UPDATE vault_records SET key_id=?,nonce=?,ciphertext=?
                           WHERE tenant=? AND purpose=?""",
                           (new_key, nonce, ciphertext, row["tenant"], row["purpose"]))
            db.execute("UPDATE vault_config SET active_key=? WHERE id=1", (new_key,))
            for tenant in {row["tenant"] for row in rows}:
                self._audit(db, now, tenant, None, "vault_encryption_key_rotated")
            self._audit(db, now, None, None, "vault_key_rotation_completed")
            return {"rotated_records": len(rows), "synthetic": True}
