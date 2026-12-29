"""IND29-B: encrypted local snapshots and isolated disposable restore drills."""
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import stat
from tempfile import TemporaryDirectory
import time

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.audit_integrity import Checkpoint, AuditUnavailable, _checkpoint
from app.identity import Forbidden, Unavailable, _initialize
from app.identity_audit_chain import _check_key, _sign
from app.privacy_controls import PrivacyStore, _configure_privacy, _privacy_event

SCHEMA = 10
DOMAIN = b"QualityRPA/IND29-B/recovery/v1"
FORMAT = 1
MAX_BYTES = 16 * 1024 * 1024
FRESHNESS_TARGET = 86400
ID = re.compile(r"[a-f0-9]{32}")
DIGEST = re.compile(r"[a-f0-9]{64}")
EVENTS = frozenset({"backup_snapshot_sealed", "recovery_sessions_revoked", "recovery_drill_verified"})


@dataclass(frozen=True)
class BackupReceipt:
    version: int
    schema: int
    snapshot_id: str
    created: int
    checkpoint: Checkpoint
    plaintext_bytes: int
    ciphertext_sha256: str


def _recovery_event(tenant, user, event, at):
    if isinstance(event, str) and event in EVENTS:
        if tenant is not None or user is not None or type(at) is not int or at < 0:
            raise Unavailable()
        return
    _privacy_event(tenant, user, event, at)


def initialize_recovery(path, mfa, ring, active, audit_key):
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_privacy(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


def _backup_key(key, mfa, ring, audit_key):
    _check_key(mfa, ring, audit_key)
    if type(key) is not bytes or len(key) != 32:
        raise Unavailable()
    if hmac.compare_digest(key, mfa) or hmac.compare_digest(key, audit_key):
        raise Unavailable()
    ring.assert_separate(key)


def _receipt(receipt):
    if (type(receipt) is not BackupReceipt or type(receipt.version) is not int or receipt.version != FORMAT
            or type(receipt.schema) is not int or receipt.schema != SCHEMA
            or type(receipt.snapshot_id) is not str or not ID.fullmatch(receipt.snapshot_id)
            or type(receipt.created) is not int or receipt.created < 0
            or type(receipt.plaintext_bytes) is not int or not 1 <= receipt.plaintext_bytes <= MAX_BYTES
            or type(receipt.ciphertext_sha256) is not str or not DIGEST.fullmatch(receipt.ciphertext_sha256)):
        raise Unavailable()
    try:
        _checkpoint(receipt.checkpoint)
    except AuditUnavailable:
        raise Unavailable() from None


def receipt_to_json(receipt):
    """Metadata for independent trusted storage; contains no encryption key."""
    _receipt(receipt)
    return json.dumps(asdict(receipt), sort_keys=True, ensure_ascii=True, separators=(",", ":"))


def receipt_from_json(value):
    """Bounded strict parser; parsing alone does not establish trust."""
    if type(value) is not str or not 1 <= len(value) <= 4096 or not value.isascii():
        raise Unavailable()

    def unique(pairs):
        result = {}
        for key, item in pairs:
            if key in result:
                raise Unavailable()
            result[key] = item
        return result

    try:
        parsed = json.loads(value, object_pairs_hook=unique)
        if type(parsed) is not dict or set(parsed) != {
                "version", "schema", "snapshot_id", "created", "checkpoint",
                "plaintext_bytes", "ciphertext_sha256"}:
            raise Unavailable()
        checkpoint = parsed["checkpoint"]
        if type(checkpoint) is not dict or set(checkpoint) != {"instance", "count", "head"}:
            raise Unavailable()
        parsed["checkpoint"] = Checkpoint(**checkpoint)
        receipt = BackupReceipt(**parsed)
        _receipt(receipt)
        return receipt
    except (ValueError, TypeError, RecursionError):
        raise Unavailable() from None


def _private_directory(path):
    try:
        root = Path(path)
        if not root.is_absolute() or root.is_symlink() or not root.is_dir():
            raise Unavailable()
        info = root.stat()
        if os.name != "nt" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077):
            raise Unavailable()
        return root
    except (OSError, ValueError, TypeError):
        raise Unavailable() from None


def _write_exclusive(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def _sync_directory(path):
    if os.name != "nt":
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0))
        try:
            os.fsync(fd)
        finally:
            os.close(fd)


def _read_bounded(path, cap):
    if path.is_symlink():
        raise Unavailable()
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or not 1 <= info.st_size <= cap
                or (os.name != "nt" and (info.st_uid != os.geteuid() or stat.S_IMODE(info.st_mode) & 0o077))):
            raise Unavailable()
        data = stream.read(cap + 1)
        if len(data) != info.st_size or len(data) > cap:
            raise Unavailable()
        return data


def _verify_blob(blob, receipt):
    if (type(blob) is not bytes or len(blob) != receipt.plaintext_bytes + 28
            or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(), receipt.ciphertext_sha256)):
        raise Unavailable()


def write_bundle(root, blob, receipt):
    """Operator-only local persistence. Caller owns the independently trusted receipt."""
    _receipt(receipt)
    _verify_blob(blob, receipt)
    root = _private_directory(root)
    bundle = root / receipt.snapshot_id
    try:
        # Exclusive directory ensures no overwrite. Receipt written last; incomplete
        # bundles remain invalid and must be handled by the trusted operator.
        bundle.mkdir(mode=0o700)
        _write_exclusive(bundle / "snapshot.bin", blob)
        _write_exclusive(bundle / "receipt.json", receipt_to_json(receipt).encode("ascii"))
        _sync_directory(bundle)
        _sync_directory(root)
    except OSError:
        raise Unavailable() from None
    saved_blob, saved_receipt = read_bundle(root, receipt.snapshot_id)
    if saved_blob != blob or saved_receipt != receipt:
        raise Unavailable()
    return {"snapshot_id": receipt.snapshot_id, "bytes": len(blob), "releitura_verificada": True}


def read_bundle(root, snapshot_id):
    """Read a complete bounded bundle. Its receipt is NOT the trusted anchor."""
    if type(snapshot_id) is not str or not ID.fullmatch(snapshot_id):
        raise Unavailable()
    bundle = _private_directory(_private_directory(root) / snapshot_id)
    try:
        if {path.name for path in bundle.iterdir()} != {"snapshot.bin", "receipt.json"}:
            raise Unavailable()
        receipt = receipt_from_json(_read_bounded(bundle / "receipt.json", 4096).decode("ascii"))
        if receipt.snapshot_id != snapshot_id:
            raise Unavailable()
        blob = _read_bounded(bundle / "snapshot.bin", MAX_BYTES + 28)
        _verify_blob(blob, receipt)
        return blob, receipt
    except (OSError, UnicodeError):
        raise Unavailable() from None


def _aad(snapshot_id, created, anchor, size):
    return DOMAIN + b"/snapshot/" + json.dumps(
        [FORMAT, SCHEMA, snapshot_id, created, anchor.instance, anchor.count, anchor.head, size],
        ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _cipher(key, snapshot_id):
    # Domain-separated PRF-derived 256-bit key for each random snapshot ID.
    return AESGCM(hmac.digest(key, DOMAIN + b"/backup-key/" + bytes.fromhex(snapshot_id), "sha256"))


def _check_db(db):
    if (db.execute("PRAGMA journal_mode").fetchone()[0].lower() != "delete"
            or db.execute("PRAGMA page_count").fetchone()[0] * db.execute("PRAGMA page_size").fetchone()[0] > MAX_BYTES
            or [tuple(row) for row in db.execute("PRAGMA integrity_check")] != [("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise Unavailable()


class RecoveryStore(PrivacyStore):
    """Schema 10, operator-only snapshot generation. No public HTTP or scheduler."""
    schema_version = SCHEMA
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_recovery_event)

    def _vault_fingerprints(self, db):
        instance, active = self._config(db)
        result = []
        for row in db.execute("SELECT * FROM vault_records ORDER BY tenant,purpose"):
            raw = self._open(instance, row, active)
            result.append((row["tenant"], row["purpose"], row["generation"], hashlib.sha256(raw).digest()))
        return tuple(result)

    def create_backup(self, backup_key):
        """Return encrypted bytes + receipt only after successful audit commit."""
        _backup_key(backup_key, self._master, self._ring, self._audit_key)
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            _check_db(db)
            self._vault_fingerprints(db)
            self._audit(db, now, None, None, "backup_snapshot_sealed")
            _check_db(db)
            if not hasattr(db, "serialize"):
                raise Unavailable()
            # SQLite serialization under the already-held write transaction
            # includes the pending backup audit event; no plaintext temp file.
            raw = db.serialize()
            if not 1 <= len(raw) <= MAX_BYTES:
                raise Unavailable()
            snapshot_id = secrets.token_hex(16)
            anchor = self._pending
            nonce = secrets.token_bytes(12)
            blob = nonce + _cipher(backup_key, snapshot_id).encrypt(
                nonce, raw, _aad(snapshot_id, now, anchor, len(raw)))
            receipt = BackupReceipt(FORMAT, SCHEMA, snapshot_id, now, anchor,
                                    len(raw), hashlib.sha256(blob).hexdigest())
        return blob, receipt


def backup_status(receipt, trusted_latest, now):
    """Receipt status only: not proof of storage durability or recoverability."""
    _receipt(receipt)
    try:
        _checkpoint(trusted_latest)
    except AuditUnavailable:
        raise Unavailable() from None
    if type(now) is not int or now < receipt.created:
        raise Unavailable()
    age = now - receipt.created
    return {"idade_segundos": age, "meta_idade_segundos": FRESHNESS_TARGET,
            "checkpoint_atual": receipt.checkpoint == trusted_latest,
            "meta_idade_atendida": age <= FRESHNESS_TARGET,
            "recuperabilidade_verificada": False}


def restore_drill(blob, receipt, trusted_latest, backup_key, mfa, ring, audit_key,
                  new_vault_key, *, clock=time.time):
    """Verify an exact trusted snapshot and rehearse recovery in a private temp DB.

    No source path, destination path, live failover, publication, or restored
    connection is accepted/returned; the temporary clone is destroyed on exit.
    """
    start = time.monotonic()
    _backup_key(backup_key, mfa, ring, audit_key)
    _receipt(receipt)
    try:
        _checkpoint(trusted_latest)
    except AuditUnavailable:
        raise Unavailable() from None
    if receipt.checkpoint != trusted_latest:
        raise Unavailable()
    now = int(clock())
    status = backup_status(receipt, trusted_latest, now)
    _verify_blob(blob, receipt)
    # Require a distinct, available key for the recovery drill. The vault itself
    # also refuses historical key reactivation.
    ring.get(new_vault_key)
    try:
        raw = _cipher(backup_key, receipt.snapshot_id).decrypt(
            blob[:12], blob[12:], _aad(receipt.snapshot_id, receipt.created,
                                     receipt.checkpoint, receipt.plaintext_bytes))
    except (InvalidTag, ValueError):
        raise Unavailable() from None
    if len(raw) != receipt.plaintext_bytes:
        raise Unavailable()
    # Private disposable file, exclusively created. No restore-overwrite API.
    try:
        with TemporaryDirectory(prefix="qualityrpa-recovery-") as temp:
            path = Path(temp) / "drill.sqlite"
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)
                stream.flush()
                os.fsync(stream.fileno())
            store = RecoveryStore(path, mfa, ring, audit_key, trusted_latest, clock=lambda: now)
            with store._transaction() as db:
                _check_db(db)
                store._clock_guard(db, now)
                last = db.execute("SELECT event FROM identity_audit ORDER BY id DESC LIMIT 1").fetchone()
                if last is None or last[0] != "backup_snapshot_sealed":
                    raise Unavailable()
                before = store._vault_fingerprints(db)
                if db.execute("SELECT 1 FROM vault_keys WHERE key_id=?", (new_vault_key,)).fetchone():
                    raise Forbidden()
                sessions = db.execute("DELETE FROM sessions").rowcount
                db.execute("UPDATE identities SET generation=generation+1 WHERE active=1")
                store._audit(db, now, None, None, "recovery_sessions_revoked")
            # Fresh, unused vault key prevents writes using restored nonce history.
            rotated = store.rotate_key(new_vault_key)
            with store._transaction() as db:
                _check_db(db)
                if (store._vault_fingerprints(db) != before
                        or db.execute("SELECT count(*) FROM sessions").fetchone()[0] != 0
                        or store._config(db)[1] != new_vault_key):
                    raise Unavailable()
                store._audit(db, now, None, None, "recovery_drill_verified")
            store.verify_integrity()
            report = {**status, "recuperabilidade_verificada": True, "sessoes_revogadas": sessions,
                      "registros_cofre_recriptografados": rotated["rotated_records"],
                      "integridade_sqlite": True, "integridade_auditoria": True,
                      "checkpoint_recuperado": trusted_latest.count,
                      "modo": "ensaio_descartavel", "producao_autorizada": False}
        return {**report, "copia_temporaria_removida": True,
                "tempo_ensaio_ms": max(0, int((time.monotonic()-start)*1000))}
    except OSError:
        raise Unavailable() from None
