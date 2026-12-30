"""IND32-D2: reconcile a synthetic committed receipt without redispatch."""
from dataclasses import dataclass
import secrets
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Forbidden, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _sign
from app.privacy_controls import _configure_privacy
from app.quality_execution import Approval, QualityExecutionStore, _event as execution_event
from app.quality_review import INTENT, _operation
from app.quality_pilot_contract import role_candidates
from app.quality_target import REVOKING

SCHEMA = 14
DOMAIN = b"QualityRPA/IND32-D2/receipt-reconciliation/v1"


@dataclass(frozen=True)
class Receipt:
    approval: Approval
    to_version: int
    state: str


class ReceiptReader(Protocol):
    def read_receipt(self, tenant: str, intent: str) -> Receipt | None: ...


def _event(tenant,user,event,at):
    if not isinstance(event,str) or not event.startswith("q32d2:"):
        return execution_event(tenant,user,event,at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at < 0:
        raise Unavailable()
    if event in ("q32d2:denied","q32d2:unavailable"):
        return
    fields=event.split(":")
    if len(fields)!=3 or fields[1] not in ("confirmed","not_observed") or not INTENT.fullmatch(fields[2]):
        raise Unavailable()


def initialize_reconciliation(path,mfa,ring,active,audit_key):
    _check_key(mfa,ring,audit_key)
    ring.get(active)
    instance=secrets.token_hex(16)
    _initialize(path,SCHEMA,lambda db:_configure_privacy(db,mfa,active,instance))
    return Checkpoint(instance,0,_sign(audit_key,b"genesis",[instance],domain=DOMAIN))


class ReconciliationStore(QualityExecutionStore):
    schema_version=SCHEMA
    audit_domain=DOMAIN
    _validate_audit_event=staticmethod(_event)

    def __init__(self,*args,receipt_reader:ReceiptReader,**kwargs):
        super().__init__(*args,**kwargs)
        self._receipt_reader=receipt_reader

    def _verify(self,db,instance):
        checkpoint=super()._verify(db,instance)
        intents=self._intents(db)
        confirmed=set()
        for seq,at,tenant,user,event in db.execute(
            "SELECT id,at,tenant,username,event FROM identity_audit "
            "WHERE event LIKE 'q32d2:confirmed:%' OR event LIKE 'q32d2:not_observed:%' "
            "OR event LIKE 'q32c3:committed:%' OR event LIKE 'q32c3:replay:%' ORDER BY id"):
            identifier=event.split(":")[2]
            item=intents.get((tenant,identifier))
            accepted=db.execute("SELECT id,at FROM identity_audit WHERE tenant=? AND username=? AND event=?",
                                (tenant,user,"q32:review:"+identifier+":accepted")).fetchone()
            if (item is None or item["state"]!="accepted" or item["code"]!="doc-approve"
                or item["version"]!="1" or item["reviewer"]!=user or accepted is None
                or seq<=accepted["id"] or at<accepted["at"]):
                raise Unavailable()
            key=(tenant,identifier)
            if event.startswith("q32d2:not_observed:"):
                if key in confirmed:
                    raise Unavailable()
            else:
                confirmed.add(key)
        return checkpoint

    def _receipt_binding(self,db,p,identifier):
        # Historical read only: do not reuse or renew execution authorization.
        # Original reviewer + current scope; deny any intervening revocation.
        item=self._intents(db).get((p.tenant,identifier))
        if (item is None or item["state"]!="accepted" or item["reviewer"]!=p.user
            or item["code"]!="doc-approve" or item["version"]!="1"):
            return None
        op=_operation(item["code"])
        if p.role not in role_candidates(op) or not self._module_granted(db,p.tenant,p.user,op.module):
            return None
        accepted=db.execute(
            "SELECT a.id,t.tag FROM identity_audit a JOIN audit_chain_tags t ON t.id=a.id "
            "WHERE a.tenant=? AND a.username=? AND a.event=?",
            (p.tenant,p.user,"q32:review:"+identifier+":accepted")).fetchone()
        if accepted is None:
            return None
        for user,event in db.execute("SELECT username,event FROM identity_audit WHERE tenant=? AND id>? ORDER BY id",
                                     (p.tenant,accepted["id"])):
            if ((user in (p.user,item["requester"]) and event in REVOKING)
                or event in ("tenant_suspended_sessions_revoked","tenant_retired_sessions_revoked",
                             "tenant_active_sessions_revoked")):
                return None
        return Approval(p.tenant,item["record"],identifier,self.checkpoint.instance,accepted["tag"],
                        item["requester"],p.user,1)

    def reconcile_document(self,token,identifier):
        """Observe an exact receipt even after approval TTL, never initiate a write.

        Absence is a point-in-time observation, not proof of rollback. A receipt
        already confirmed in signed history disappearing is an integrity error.
        """
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        result,error=None,Forbidden
        with self._transaction() as db:
            now=self._now()
            self._clock_guard(db,now)
            p=self._principal(db,token,now,"modulos.consultar")
            binding=self._receipt_binding(db,p,identifier)
            event="q32d2:denied"
            if binding is not None:
                event,error="q32d2:unavailable",Unavailable
                try:
                    receipt=self._receipt_reader.read_receipt(p.tenant,identifier)
                except Exception:
                    receipt=False
                known=db.execute("SELECT 1 FROM identity_audit WHERE tenant=? AND event IN (?,?,?) LIMIT 1",
                                 (p.tenant,"q32c3:committed:"+identifier,"q32c3:replay:"+identifier,
                                  "q32d2:confirmed:"+identifier)).fetchone()
                if receipt is None and known is None:
                    result="not_observed"
                elif (type(receipt) is Receipt and type(receipt.approval) is Approval
                      and type(receipt.approval.version) is int and receipt.approval==binding
                      and type(receipt.to_version) is int and receipt.to_version==2 and receipt.state=="vigente"):
                    result="confirmed"
                end=self._now()
                self._clock_guard(db,end)
                if result is not None:
                    self._principal(db,token,end,"modulos.consultar")
                    event,error="q32d2:"+result+":"+identifier,None
            self._audit(db,self._now(),p.tenant,p.user,event)
        if error is not None:
            raise error()
        return {"reconciliacao_sintetica":result,"somente_leitura":True,
                "nova_execucao":False,"autorizacao_de_execucao":False,
                "rollback_confirmado":False,"producao_autorizada":False}
