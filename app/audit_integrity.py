"""IND27-A: offline synthetic audit chain, not an immutable audit service."""
from dataclasses import dataclass
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import time
from contextlib import contextmanager

DOMAIN = b"QualityRPA/IND27-A/v1"
SCHEMA = 1
MAX_EVENTS = 10000
EVENTS = frozenset({"login_allowed", "login_denied", "access_denied",
                    "session_revoked", "credential_rotated", "provider_denied",
                    "review_requested", "review_completed", "privacy_requested"})
DEMO = re.compile(r"DEMO-[A-Z0-9][A-Z0-9-]{0,23}")
HEX = re.compile(r"[0-9a-f]{64}")
INSTANCE = re.compile(r"[0-9a-f]{32}")


class AuditUnavailable(Exception):
    """Generic error; no audit data, key or filesystem path in the message."""


@dataclass(frozen=True)
class Checkpoint:
    instance: str
    count: int
    head: str


def _encode(items):
    return json.dumps(items, ensure_ascii=True, separators=(",", ":")).encode("ascii")


def _mac(key, label, items):
    return hmac.new(key, DOMAIN + b"/" + label + b"/" + _encode(items),
                    hashlib.sha256).hexdigest()


def _key(key):
    if type(key) is not bytes or len(key) != 32:
        raise AuditUnavailable("Audit unavailable")


def _identifier(value):
    return isinstance(value, str) and DEMO.fullmatch(value) is not None


def _event(tenant, actor, event):
    if not _identifier(tenant) or not _identifier(actor) or not isinstance(event, str) or event not in EVENTS:
        raise AuditUnavailable("Audit unavailable")


def _checkpoint(value):
    if (type(value) is not Checkpoint or not isinstance(value.instance, str)
            or not INSTANCE.fullmatch(value.instance) or type(value.count) is not int
            or not 0 <= value.count <= MAX_EVENTS or not isinstance(value.head, str)
            or not HEX.fullmatch(value.head)):
        raise AuditUnavailable("Audit unavailable")


def initialize(path, key):
    """Create only a new file, using an existing private operator directory."""
    _key(key)
    path = Path(path)
    created = False
    db = None
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        created = True
        os.close(fd)
        db = sqlite3.connect(path, isolation_level=None)
        db.execute("BEGIN IMMEDIATE")
        instance = secrets.token_hex(16)
        db.execute("CREATE TABLE audit_meta (id INTEGER PRIMARY KEY CHECK(id=1), instance TEXT NOT NULL)")
        db.execute("CREATE TABLE audit_events (seq INTEGER PRIMARY KEY, ts INTEGER NOT NULL, tenant TEXT NOT NULL, actor TEXT NOT NULL, event TEXT NOT NULL, previous TEXT NOT NULL, tag TEXT NOT NULL)")
        db.execute("INSERT INTO audit_meta VALUES(1,?)", (instance,))
        db.execute("PRAGMA user_version=1")
        db.commit()
        return Checkpoint(instance, 0, _mac(key, b"genesis", [instance]))
    except (OSError, sqlite3.Error, ValueError, TypeError):
        if db is not None:
            db.close()
            db = None
        if created:
            try:
                path.unlink()
            except OSError:
                pass
        raise AuditUnavailable("Audit unavailable") from None
    finally:
        if db is not None:
            db.close()


class AuditChain:
    """Single local ledger. Caller owns independent, trusted checkpoints."""

    def __init__(self, path, key):
        _key(key)
        self._path = Path(path).absolute()
        self._key = key

    def __repr__(self):
        return "<AuditChain redacted>"

    @contextmanager
    def _transaction(self, write=False):
        db = None
        try:
            # mode=rw prevents silently creating a missing ledger.
            db = sqlite3.connect(self._path.as_uri() + "?mode=rw", uri=True,
                                 isolation_level=None, timeout=5)
            db.execute("BEGIN IMMEDIATE" if write else "BEGIN")
            if db.execute("PRAGMA user_version").fetchone()[0] != SCHEMA:
                raise AuditUnavailable("Audit unavailable")
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if tables != {"audit_meta", "audit_events"}:
                raise AuditUnavailable("Audit unavailable")
            yield db
            db.commit()
        except (sqlite3.Error, OSError, ValueError, TypeError, OverflowError, UnicodeError):
            raise AuditUnavailable("Audit unavailable") from None
        finally:
            if db is not None:
                db.close()

    def _verify(self, db, anchor):
        _checkpoint(anchor)
        meta = db.execute("SELECT id, instance FROM audit_meta").fetchall()
        if len(meta) != 1 or meta[0] != (1, anchor.instance):
            raise AuditUnavailable("Audit unavailable")
        instance = anchor.instance
        head = _mac(self._key, b"genesis", [instance])
        anchor_head = head if anchor.count == 0 else None
        count = 0
        for row in db.execute("SELECT seq,ts,tenant,actor,event,previous,tag FROM audit_events ORDER BY seq"):
            seq, ts, tenant, actor, event, previous, tag = row
            count += 1
            if count > MAX_EVENTS or seq != count or type(ts) is not int or ts < 0:
                raise AuditUnavailable("Audit unavailable")
            _event(tenant, actor, event)
            if not isinstance(previous, str) or not isinstance(tag, str) or not HEX.fullmatch(tag) or previous != head:
                raise AuditUnavailable("Audit unavailable")
            expected = _mac(self._key, b"event", [instance, seq, ts, tenant, actor, event, previous])
            if not hmac.compare_digest(tag, expected):
                raise AuditUnavailable("Audit unavailable")
            head = tag
            if count == anchor.count:
                anchor_head = head
        if anchor_head is None or not hmac.compare_digest(anchor_head, anchor.head):
            raise AuditUnavailable("Audit unavailable")
        return Checkpoint(instance, count, head)

    def verify(self, anchor):
        """Verify the entire chain, including the trusted checkpoint prefix."""
        with self._transaction() as db:
            return self._verify(db, anchor)

    def append(self, anchor, tenant, actor, event):
        """Verify then append atomically. A stale checkpoint cannot write."""
        _event(tenant, actor, event)
        with self._transaction(write=True) as db:
            current = self._verify(db, anchor)
            if current != anchor or current.count >= MAX_EVENTS:
                raise AuditUnavailable("Audit unavailable")
            seq = current.count + 1
            ts = int(time.time())
            tag = _mac(self._key, b"event", [current.instance, seq, ts, tenant, actor, event, current.head])
            db.execute("INSERT INTO audit_events VALUES(?,?,?,?,?,?,?)",
                       (seq, ts, tenant, actor, event, current.head, tag))
            result = Checkpoint(current.instance, seq, tag)
            if self._verify(db, result) != result:
                raise AuditUnavailable("Audit unavailable")
            return result
