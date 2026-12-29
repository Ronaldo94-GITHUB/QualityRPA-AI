"""IND27-B: atomic authenticated identity audit in a NEW offline vault schema."""
from contextlib import contextmanager
import hashlib
import hmac
import json
import re
import secrets
import threading

from app.audit_integrity import Checkpoint, AuditUnavailable, _checkpoint, _key
from app.identity import Unavailable, _initialize, _validate_demo
from app.identity_mfa import _master_ok
from app.rbac_policy import ACTIONS, MODULES
from app.secret_vault import VaultStore, TABLES as VAULT_TABLES, _configure, PURPOSES

SCHEMA = 6
TABLES = VAULT_TABLES | {"audit_chain_meta", "audit_chain_tags"}
MAX_EVENTS = 10000
DOMAIN = b"QualityRPA/IND27-B/identity-audit/v1"
SIMPLE = frozenset({
    "provisioned", "credentials_rotated", "account_disabled", "login_succeeded",
    "login_denied", "logout", "sessions_revoked", "mfa_provisioned",
    "mfa_activated", "mfa_activation_denied", "mfa_recovery_rotated",
    "mfa_recovery_denied", "rbac_scope_changed_sessions_revoked",
    "tenant_registered", "tenant_active_sessions_revoked",
    "tenant_suspended_sessions_revoked", "tenant_retired_sessions_revoked",
    "vault_encryption_key_rotated", "vault_key_rotation_completed",
})
VAULT_EVENTS = frozenset({"vault_created", "vault_replaced",
                          "vault_proof_allowed", "vault_proof_denied"})
RECORD = re.compile(r"DEMO-R-[a-f0-9]{32}")
HEX = re.compile(r"[a-f0-9]{64}")
INSTANCE = re.compile(r"[a-f0-9]{32}")


def _sign(key, label, values, *, domain=DOMAIN):
    data = json.dumps(values, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    return hmac.new(key, domain + b"/" + label + b"/" + data,
                    hashlib.sha256).hexdigest()


def _check_key(mfa, ring, audit_key):
    _master_ok(mfa)
    try:
        _key(audit_key)
    except AuditUnavailable:
        raise Unavailable() from None
    if hmac.compare_digest(mfa, audit_key):
        raise Unavailable()
    ring.assert_separate(mfa)
    ring.assert_separate(audit_key)


def _event(tenant, user, event, timestamp):
    try:
        if tenant is not None:
            _validate_demo(tenant)
        if user is not None:
            _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if ((user is not None and tenant is None) or type(timestamp) is not int
            or timestamp < 0 or not isinstance(event, str) or len(event) > 150):
        raise Unavailable()
    if event in SIMPLE:
        return
    fields = event.split(":")
    if len(fields) < 3 or fields[0] != "rbac" or fields[1] not in MODULES:
        raise Unavailable()
    if len(fields) == 3 and fields[1] in PURPOSES and fields[2] in VAULT_EVENTS:
        return
    if (len(fields) not in (4, 5) or fields[2] not in ACTIONS
            or fields[3] not in {"permitido", "negado", "limitado"}):
        raise Unavailable()
    if len(fields) == 5 and (fields[3] != "permitido" or not RECORD.fullmatch(fields[4])):
        raise Unavailable()


def _configure_audited(db, mfa, active, instance):
    _configure(db, mfa, active)
    db.execute("CREATE TABLE audit_chain_meta (id INTEGER PRIMARY KEY CHECK(id=1), instance TEXT NOT NULL)")
    db.execute("""CREATE TABLE audit_chain_tags (
        id INTEGER PRIMARY KEY REFERENCES identity_audit(id),
        previous TEXT NOT NULL, tag TEXT NOT NULL)""")
    db.execute("INSERT INTO audit_chain_meta VALUES(1,?)", (instance,))


def initialize_audited_vault(path, mfa, ring, active, audit_key):
    """Explicitly initialise a new disposable schema; no migration or HTTP."""
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)

    _initialize(path, SCHEMA, lambda db: _configure_audited(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance]))


class AuditedVaultStore(VaultStore):
    """Integrates existing audit calls with mutations in the same transaction.

    The caller must preserve the latest checkpoint independently after commit.
    No automatic recovery, storage of the audit key, or production interface.
    """

    schema_version = SCHEMA
    tables = TABLES
    _validate_audit_event = staticmethod(_event)
    audit_domain = DOMAIN

    def __init__(self, path, mfa, ring, audit_key, anchor, **kwargs):
        _check_key(mfa, ring, audit_key)
        try:
            _checkpoint(anchor)
        except AuditUnavailable:
            raise Unavailable() from None
        super().__init__(path, mfa, ring, **kwargs)
        self._audit_key = audit_key
        self._anchor = anchor
        self._pending = None
        self._audit_lock = threading.RLock()

    def __repr__(self):
        return "<AuditedVaultStore redacted>"

    @property
    def checkpoint(self):
        """Last committed checkpoint for this handle; not independently stored."""
        with self._audit_lock:
            return self._anchor

    def _verify(self, db, instance):
        meta = db.execute("SELECT id,instance FROM audit_chain_meta LIMIT 2").fetchall()
        if (len(meta) != 1 or tuple(meta[0]) != (1, instance)
                or not isinstance(instance, str) or not INSTANCE.fullmatch(instance)):
            raise Unavailable()
        if db.execute("SELECT count(*) FROM identity_audit").fetchone()[0] != db.execute(
                "SELECT count(*) FROM audit_chain_tags").fetchone()[0]:
            raise Unavailable()
        head = _sign(self._audit_key, b"genesis", [instance], domain=self.audit_domain)
        count = 0
        for row in db.execute("""SELECT a.id,a.at,a.tenant,a.username,a.event,t.previous,t.tag
                FROM identity_audit a LEFT JOIN audit_chain_tags t ON t.id=a.id ORDER BY a.id"""):
            seq, at, tenant, user, event, prev, tag = tuple(row)
            count += 1
            if count > MAX_EVENTS or seq != count or prev != head or not isinstance(tag, str) or not HEX.fullmatch(tag):
                raise Unavailable()
            self._validate_audit_event(tenant, user, event, at)
            expected = _sign(self._audit_key, b"event", [instance, seq, at, tenant, user, event, prev], domain=self.audit_domain)
            if not hmac.compare_digest(expected, tag):
                raise Unavailable()
            head = tag
        return Checkpoint(instance, count, head)

    @contextmanager
    def _transaction(self):
        # Serialize all operations on this handle. Other handles must present the
        # latest independently retained checkpoint; SQLite serializes writers.
        with self._audit_lock:
            if self._pending is not None:
                raise Unavailable()
            try:
                with super()._transaction() as db:
                    current = self._verify(db, self._anchor.instance)
                    if current != self._anchor:
                        raise Unavailable()
                    self._pending = current
                    yield db
                    result = self._pending
                    if self._verify(db, result.instance) != result:
                        raise Unavailable()
                # The outer identity transaction committed successfully.
                self._anchor = result
            finally:
                self._pending = None

    def _audit(self, db, now, tenant, user, event):
        # Override retention pruning: the chain is append-only and bounded.
        # Unknown event formats break the operation instead of logging free text.
        self._validate_audit_event(tenant, user, event, now)
        current = self._pending
        if current is None or current.count >= MAX_EVENTS:
            raise Unavailable()
        seq = current.count + 1
        tag = _sign(self._audit_key, b"event",
                    [current.instance, seq, now, tenant, user, event, current.head], domain=self.audit_domain)
        db.execute("INSERT INTO identity_audit(id,at,tenant,username,event) VALUES(?,?,?,?,?)",
                   (seq, now, tenant, user, event))
        db.execute("INSERT INTO audit_chain_tags VALUES(?,?,?)", (seq, current.head, tag))
        self._pending = Checkpoint(current.instance, seq, tag)

    def verify_integrity(self):
        """Trusted local operator API. No global audit data or HTTP endpoint."""
        with self._transaction():
            pass
        return self.checkpoint
