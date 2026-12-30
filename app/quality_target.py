"""IND32-C2: read-only synthetic target reconciliation, not authorization to execute."""
from dataclasses import dataclass
import secrets
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Forbidden, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _sign
from app.privacy_controls import _configure_privacy
from app.quality_review import QualityReviewStore, _operation, _quality_event, INTENT, TTL
from app.quality_pilot_contract import role_candidates
from app.rbac_policy import allowed_actions

SCHEMA = 12
DOMAIN = b"QualityRPA/IND32-C2/target-observation/v1"
PREFIX = "q32c2:"
REVOKING = frozenset(("rbac_scope_changed_sessions_revoked", "account_disabled", "credentials_rotated",
                      "mfa_recovery_rotated", "logout", "sessions_revoked", "privacy_account_closed"))


@dataclass(frozen=True)
class TargetSnapshot:
    tenant: str
    kind: str
    record: str
    version: int
    state: str


class TargetReader(Protocol):
    """Trusted server-side dependency, never chosen or populated by API callers."""
    def read(self, tenant: str, kind: str, record: str) -> TargetSnapshot | None: ...


def _target_event(tenant, user, event, at):
    if not isinstance(event, str) or not event.startswith(PREFIX):
        return _quality_event(tenant, user, event, at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at < 0:
        raise Unavailable()
    if event in ("q32c2:denied", "q32c2:unavailable"):
        return
    fields = event.split(":")
    if len(fields) == 3 and fields[1] == "match" and INTENT.fullmatch(fields[2]):
        return
    raise Unavailable()


def initialize_quality_target(path, mfa, ring, active, audit_key):
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_privacy(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


def _kind(code):
    return {"nc": "nc", "doc": "document", "audit": "audit"}[code.split("-", 1)[0]]


class QualityTargetStore(QualityReviewStore):
    schema_version = SCHEMA
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_target_event)

    def __init__(self, path, mfa, ring, audit_key, anchor, *, reader: TargetReader, **kwargs):
        super().__init__(path, mfa, ring, audit_key, anchor, **kwargs)
        self._reader = reader

    def _verify(self, db, instance):
        checkpoint = super()._verify(db, instance)
        intents = self._intents(db)
        for sequence, at, tenant, user, event in db.execute("SELECT id,at,tenant,username,event FROM identity_audit WHERE event LIKE 'q32c2:match:%'"):
            item = intents.get((tenant, event.split(":")[2]))
            if (item is None or item["state"] != "accepted" or item["reviewer"] != user
                    or not item["created"] <= at < item["created"] + TTL):
                raise Unavailable()
            # Match must follow the signed acceptance, never predate it.
            review = db.execute("SELECT id,at FROM identity_audit WHERE tenant=? AND username=? AND event=?",
                                (tenant, user, "q32:review:" + event.split(":")[2] + ":accepted")).fetchone()
            if review is None or sequence <= review["id"] or at < review["at"]:
                raise Unavailable()
        return checkpoint

    def _current_review(self, db, p, identifier, now):
        item = self._intents(db).get((p.tenant, identifier))
        if (item is None or item["state"] != "accepted" or item["reviewer"] != p.user
                or not item["created"] <= now < item["created"] + TTL):
            return None
        op = _operation(item["code"])
        requester = db.execute("SELECT active,role,generation FROM identities WHERE tenant=? AND username=?",
                               (p.tenant, item["requester"])).fetchone()
        if (requester is None or requester["active"] != 1 or requester["generation"] != item["generation"]
                or "enviar" not in allowed_actions(requester["role"], op.module)
                or not self._module_granted(db, p.tenant, item["requester"], op.module)
                or p.role not in role_candidates(op) or not self._module_granted(db, p.tenant, p.user, op.module)):
            return None
        accepted = db.execute("SELECT id FROM identity_audit WHERE tenant=? AND username=? AND event=?",
                              (p.tenant, p.user, "q32:review:" + identifier + ":accepted")).fetchone()
        if accepted is None:
            return None
        for user, event in db.execute("SELECT username,event FROM identity_audit WHERE tenant=? AND id>? ORDER BY id",
                                      (p.tenant, accepted["id"])):
            if ((user in (p.user, item["requester"]) and event in REVOKING)
                    or event in ("tenant_suspended_sessions_revoked", "tenant_retired_sessions_revoked",
                                 "tenant_active_sessions_revoked")):
                return None
        return item, op

    def observe(self, token, identifier):
        """Read one exact target under the authenticated tenant; no write or capability.

        SQLite serializes identity checks and audit. PostgreSQL observation is
        separate and read-only: this is NOT a cross-database atomic commit.
        """
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        error = Forbidden
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            current = self._current_review(db, p, identifier, now)
            event = "q32c2:denied"
            if current is not None:
                item, op = current
                kind = _kind(item["code"])
                try:
                    snapshot = self._reader.read(p.tenant, kind, item["record"])
                except Exception:
                    snapshot = None
                    event, error = "q32c2:unavailable", Unavailable
                if snapshot is not None:
                    if (type(snapshot) is TargetSnapshot and type(snapshot.tenant) is str
                            and type(snapshot.kind) is str and type(snapshot.record) is str
                            and type(snapshot.version) is int and type(snapshot.state) is str
                            and (snapshot.tenant, snapshot.kind, snapshot.record, snapshot.version) ==
                            (p.tenant, kind, item["record"], int(item["version"]))
                            and snapshot.state in op.states):
                        end = self._now()
                        if now <= end < item["created"] + TTL:
                            # Revalidate session at the observation completion time.
                            self._principal(db, token, end, "modulos.consultar")
                            event, error = "q32c2:match:" + identifier, None
                now = self._now()
                self._clock_guard(db, now)
            self._audit(db, now, p.tenant, p.user, event)
        if error is not None:
            raise error()
        return {"observacao_sintetica": "compatível", "somente_leitura": True,
                "autorizacao_de_execucao": False, "execucao_operacional": False,
                "postgresql_alterado": False, "staging_autorizado": False, "producao_autorizada": False}
