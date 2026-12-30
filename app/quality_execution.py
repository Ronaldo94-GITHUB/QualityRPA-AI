"""IND32-C3 synthetic document approval only; not an operational service."""
from dataclasses import dataclass
import secrets
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Forbidden, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import MAX_EVENTS, _check_key, _sign
from app.privacy_controls import _configure_privacy
from app.quality_review import INTENT, TTL
from app.quality_target import QualityTargetStore, _target_event

SCHEMA = 13
DOMAIN = b"QualityRPA/IND32-C3/document-approval/v1"


@dataclass(frozen=True)
class Approval:
    tenant: str
    record: str
    intent: str
    instance: str
    tag: str
    author: str
    reviewer: str
    version: int


class ApprovalWriter(Protocol):
    def apply(self, approval: Approval) -> str: ...


def _event(tenant, user, event, at):
    if not isinstance(event, str) or not event.startswith("q32c3:"):
        return _target_event(tenant, user, event, at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at < 0:
        raise Unavailable()
    if event in ("q32c3:denied", "q32c3:unavailable"):
        return
    fields = event.split(":")
    if len(fields) != 3 or fields[1] not in ("committed", "replay") or not INTENT.fullmatch(fields[2]):
        raise Unavailable()


def initialize_quality_execution(path, mfa, ring, active, audit_key):
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_privacy(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


class QualityExecutionStore(QualityTargetStore):
    schema_version = SCHEMA
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_event)

    def __init__(self, *args, writer: ApprovalWriter, **kwargs):
        super().__init__(*args, **kwargs)
        self._writer = writer

    def _verify(self, db, instance):
        checkpoint = super()._verify(db, instance)
        intents = self._intents(db)
        for seq, at, tenant, user, event in db.execute(
                "SELECT id,at,tenant,username,event FROM identity_audit "
                "WHERE event LIKE 'q32c3:committed:%' OR event LIKE 'q32c3:replay:%'"):
            identifier = event.split(":")[2]
            item = intents.get((tenant, identifier))
            accepted = db.execute("SELECT id,at FROM identity_audit WHERE tenant=? AND username=? AND event=?",
                                  (tenant, user, "q32:review:" + identifier + ":accepted")).fetchone()
            if (item is None or item["code"] != "doc-approve" or item["version"] != "1"
                    or item["state"] != "accepted" or item["reviewer"] != user
                    or accepted is None or seq <= accepted["id"] or at < accepted["at"]):
                raise Unavailable()
        return checkpoint

    def execute_document(self, token, identifier):
        """Trusted synthetic bridge. PG receipt is authoritative for retries.

        SQLite lock serializes identity checks; no distributed atomic commit.
        An uncertain PG outcome is never reported as a failed/undone write.
        """
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        error, result = Forbidden, None
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            current = self._current_review(db, p, identifier, now)
            event = "q32c3:denied"
            if current is not None:
                item, _ = current
                if item["code"] == "doc-approve" and item["version"] == "1":
                    accepted = db.execute(
                        "SELECT a.id,t.tag FROM identity_audit a JOIN audit_chain_tags t ON t.id=a.id "
                        "WHERE a.tenant=? AND a.username=? AND a.event=?",
                        (p.tenant, p.user, "q32:review:" + identifier + ":accepted")).fetchone()
                    if accepted is None:
                        raise Unavailable()
                    approval = Approval(p.tenant, item["record"], identifier, self.checkpoint.instance,
                                        accepted["tag"], item["requester"], p.user, 1)
                    end = self._now()
                    if now <= end < item["created"] + TTL:
                        self._principal(db, token, end, "modulos.consultar")
                        if self._pending is None or self._pending.count >= MAX_EVENTS:
                            raise Unavailable()
                        try:
                            result = self._writer.apply(approval)
                        except Exception:
                            result = None
                        if type(result) is str and result in ("committed", "replay"):
                            event, error = "q32c3:" + result + ":" + identifier, None
                        elif type(result) is not str or result != "denied":
                            event, error = "q32c3:unavailable", Unavailable
            self._audit(db, self._now(), p.tenant, p.user, event)
        if error is not None:
            raise error()
        return {"resultado_sintetico": result, "execucao_operacional": False,
                "staging_autorizado": False, "producao_autorizada": False}
