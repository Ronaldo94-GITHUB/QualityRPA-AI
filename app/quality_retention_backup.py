"""IND34-C3-B1: encrypted synthetic SQLite backup and quarantined verification.

No restored runtime, database promotion, session use or approval replay.
The backup receipt and latest evidence tag must be independently retained.
"""
from contextlib import closing
from dataclasses import asdict, dataclass
import hashlib
import hmac
import json
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import time

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_retention_recovery import capture, reconcile, seal, Evidence, _checkpoint, _hex, _key
from app.recovery_drill import _private_directory, _read_bounded, _write_exclusive, _sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B1/retention-backup/v1"
FORMAT=1
MAX_BYTES=16*1024*1024
MAX_SECONDS=20


@dataclass(frozen=True)
class Receipt:
    version:int
    snapshot_id:str
    checkpoint:Checkpoint
    plaintext_bytes:int
    ciphertext_sha256:str


def _receipt(r):
    if (type(r) is not Receipt or type(r.version) is not int or r.version!=FORMAT
            or not _hex(r.snapshot_id,32) or type(r.plaintext_bytes) is not int
            or not 1<=r.plaintext_bytes<=MAX_BYTES or not _hex(r.ciphertext_sha256,64)):
        raise Unavailable()
    _checkpoint(r.checkpoint)


def _keys(*keys):
    for k in keys:
        _key(k)
    if len(set(keys))!=len(keys):
        raise Unavailable()


def _cipher(key,snapshot_id):
    return AESGCM(hmac.digest(key,DOMAIN+b"/key/"+bytes.fromhex(snapshot_id),"sha256"))


def _aad(snapshot_id,checkpoint,size):
    return DOMAIN+b"\0"+json.dumps([FORMAT,snapshot_id,asdict(checkpoint),size],
                                    sort_keys=True,separators=(",",":")).encode("ascii")


def _verify_blob(blob,receipt):
    _receipt(receipt)
    if (type(blob) is not bytes or len(blob)!=receipt.plaintext_bytes+28
            or not hmac.compare_digest(hashlib.sha256(blob).hexdigest(),receipt.ciphertext_sha256)):
        raise Unavailable()


def receipt_json(r):
    _receipt(r)
    return json.dumps(asdict(r),sort_keys=True,separators=(",",":"))


def parse_receipt(raw):
    if type(raw) is not str or not 1<=len(raw)<=4096 or not raw.isascii():
        raise Unavailable()
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:
                raise Unavailable()
            result[k]=v
        return result
    try:
        d=json.loads(raw,object_pairs_hook=unique)
        if type(d) is not dict or set(d)!={"version","snapshot_id","checkpoint","plaintext_bytes","ciphertext_sha256"}:
            raise Unavailable()
        if type(d["checkpoint"]) is not dict or set(d["checkpoint"])!={"instance","count","head"}:
            raise Unavailable()
        r=Receipt(d["version"],d["snapshot_id"],Checkpoint(**d["checkpoint"]),d["plaintext_bytes"],d["ciphertext_sha256"])
        _receipt(r)
        return r
    except Exception:
        raise Unavailable() from None


def _check_db(db):
    if (db.execute("PRAGMA page_size").fetchone()[0]*db.execute("PRAGMA page_count").fetchone()[0]>MAX_BYTES
            or [tuple(r) for r in db.execute("PRAGMA integrity_check")]!=[("ok",)]
            or db.execute("PRAGMA foreign_key_check").fetchone() is not None):
        raise Unavailable()


def _snapshot(source,expected,audit_key):
    """Bounded SQLite online backup. Verify the COPY against the external anchor."""
    deadline=time.monotonic()+MAX_SECONDS
    page_size=0
    def progress(status,remaining,total):
        if time.monotonic()>deadline or total*page_size>MAX_BYTES:
            raise Unavailable()
    with TemporaryDirectory(prefix="qrp34c3b1-backup-") as tmp:
        copied=Path(tmp)/"copy.sqlite"
        # Private directory and exclusive file; no source transaction mutation.
        _write_exclusive(copied,b"")
        with closing(sqlite3.connect(Path(source).resolve(strict=True).as_uri()+"?mode=ro",uri=True,timeout=3)) as src:
            src.execute("PRAGMA query_only=ON")
            src.execute("PRAGMA trusted_schema=OFF")
            page_size=src.execute("PRAGMA page_size").fetchone()[0]
            if src.execute("PRAGMA page_count").fetchone()[0]*page_size>MAX_BYTES:
                raise Unavailable()
            with closing(sqlite3.connect(copied,timeout=3)) as dst:
                dst.execute("PRAGMA trusted_schema=OFF")
                src.backup(dst,pages=128,progress=progress,sleep=0.05)
                # Independent conventional database file; no WAL sidecar in bundle.
                if dst.execute("PRAGMA journal_mode=DELETE").fetchone()[0].lower()!="delete":
                    raise Unavailable()
                _check_db(dst)
        capture(copied,audit_key,expected)
        return _read_bounded(copied,MAX_BYTES)


def create_backup(source,expected,audit_key,backup_key):
    """No persistent plaintext output. Snapshot must match trusted checkpoint."""
    _keys(audit_key,backup_key)
    _checkpoint(expected)
    try:
        plain=_snapshot(source,expected,audit_key)
        snapshot_id=secrets.token_hex(16)
        nonce=secrets.token_bytes(12)
        blob=nonce+_cipher(backup_key,snapshot_id).encrypt(nonce,plain,_aad(snapshot_id,expected,len(plain)))
        r=Receipt(FORMAT,snapshot_id,expected,len(plain),hashlib.sha256(blob).hexdigest())
        _verify_blob(blob,r)
        return blob,r
    except Exception:
        raise Unavailable() from None


def write_bundle(root,blob,receipt):
    _verify_blob(blob,receipt)
    root=_private_directory(root)
    bundle=root/receipt.snapshot_id
    try:
        bundle.mkdir(mode=0o700)
        _write_exclusive(bundle/"snapshot.bin",blob)
        _write_exclusive(bundle/"receipt.json",receipt_json(receipt).encode("ascii"))
        _sync_directory(bundle)
        _sync_directory(root)
        if read_bundle(root,receipt.snapshot_id)!=(blob,receipt):
            raise Unavailable()
        return receipt.snapshot_id
    except Exception:
        raise Unavailable() from None


def read_bundle(root,snapshot_id):
    if not _hex(snapshot_id,32):
        raise Unavailable()
    try:
        bundle=_private_directory(_private_directory(root)/snapshot_id)
        if {p.name for p in bundle.iterdir()}!={"snapshot.bin","receipt.json"}:
            raise Unavailable()
        r=parse_receipt(_read_bounded(bundle/"receipt.json",4096).decode("ascii"))
        if r.snapshot_id!=snapshot_id:
            raise Unavailable()
        blob=_read_bounded(bundle/"snapshot.bin",MAX_BYTES+28)
        _verify_blob(blob,r)
        return blob,r
    except Exception:
        raise Unavailable() from None


def recover_bundle(root,snapshot_id,expected_receipt,evidence,expected_tag,audit_key,evidence_key,backup_key):
    """Decrypt into a temporary private quarantine, verify, then remove it.

    Never accepts a destination path or returns the plaintext database.
    No process serving the recovered identity or database is instantiated.
    """
    _keys(audit_key,evidence_key,backup_key)
    _receipt(expected_receipt)
    try:
        if (type(evidence) is not Evidence or expected_receipt.checkpoint!=evidence.cutoff.checkpoint
                or snapshot_id!=expected_receipt.snapshot_id or not _hex(expected_tag,64)
                or not _hex(evidence.tag,64)):
            raise Unavailable()
        authenticated=seal(evidence.cutoff,evidence.latest,evidence_key)
        if not hmac.compare_digest(authenticated.tag,evidence.tag) or not hmac.compare_digest(evidence.tag,expected_tag):
            raise Unavailable()
        blob,r=read_bundle(root,snapshot_id)
        if r!=expected_receipt:
            raise Unavailable()
        plain=_cipher(backup_key,r.snapshot_id).decrypt(blob[:12],blob[12:],_aad(r.snapshot_id,r.checkpoint,r.plaintext_bytes))
        if len(plain)!=r.plaintext_bytes:
            raise Unavailable()
        with TemporaryDirectory(prefix="qrp34c3b1-quarantine-") as tmp:
            path=Path(tmp)/"quarantined.sqlite"
            _write_exclusive(path,plain)
            with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=3)) as db:
                db.execute("PRAGMA query_only=ON")
                db.execute("PRAGMA trusted_schema=OFF")
                _check_db(db)
            result=reconcile(path,audit_key,evidence_key,evidence,expected_tag)
        return {**result,"quarantine_removed":True,"snapshot_id":r.snapshot_id,"runtime_started":False}
    except Exception:
        raise Unavailable() from None
