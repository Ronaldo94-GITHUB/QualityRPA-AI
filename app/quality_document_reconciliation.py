"""IND33-C1: read-only reconciliation of signed synthetic document decisions."""
from dataclasses import asdict,dataclass,field
from datetime import date
import hashlib
import json
import re
import secrets
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Forbidden,Unavailable,_initialize,_validate_demo
from app.identity_audit_chain import _check_key,_sign
from app.privacy_controls import _configure_privacy
from app.quality_document_lifecycle import HEX,RULES,Review,_review
from app.quality_document_proof import DocumentProofStore,_event as proof_event
from app.quality_pilot_contract import role_candidates
from app.quality_review import INTENT,RECORD,_operation
from app.quality_target import REVOKING
from app.rbac_policy import allowed_actions

SCHEMA=16
DOMAIN=b"QualityRPA/IND33-C1/document-reconciliation/v1"
FAMILY=re.compile(r"DEMO-D-[a-f0-9]{32}")
TENANT_REVOKING=frozenset(("tenant_suspended_sessions_revoked","tenant_retired_sessions_revoked",
                            "tenant_active_sessions_revoked"))


@dataclass(frozen=True)
class FamilyReceipt:
    review: Review=field(repr=False)
    family: str
    revision: int
    to_state: str
    to_version: int
    replaced_record: str|None
    decision_date: date
    key_version: int
    payload_digest: str=field(repr=False)


class FamilyReceiptReader(Protocol):
    def read_receipt(self,tenant:str,intent:str)->FamilyReceipt|None: ...


def receipt_digest(receipt,binding):
    """Validate the exact historical binding and hash the complete receipt.

    The hash detects a later change after confirmation, not an initial
    privileged database forgery. The reader is a trusted storage dependency.
    """
    if type(receipt) is not FamilyReceipt:
        raise Unavailable()
    try:
        rule=_review(receipt.review)
        _review(binding)
    except Forbidden:
        raise Unavailable() from None
    if (receipt.review!=binding or type(receipt.family) is not str or not FAMILY.fullmatch(receipt.family)
        or type(receipt.revision) is not int or not 1<=receipt.revision<=10000
        or type(receipt.to_state) is not str or type(receipt.to_version) is not int
        or (receipt.to_state,receipt.to_version)!=(rule[2],rule[3])
        or type(receipt.decision_date) is not date
        or not date(2000,1,1)<=receipt.decision_date<=date(2100,12,31)
        or type(receipt.key_version) is not int or not 1<=receipt.key_version<=999_999_999
        or type(receipt.payload_digest) is not str or not HEX.fullmatch(receipt.payload_digest)):
        raise Unavailable()
    replaced=receipt.replaced_record
    if replaced is not None and (binding.operation!="doc-approve" or type(replaced) is not str
        or not RECORD.fullmatch(replaced) or replaced==binding.record or receipt.revision==1):
        raise Unavailable()
    data=asdict(receipt)
    data["decision_date"]=receipt.decision_date.isoformat()
    data["domain"]=DOMAIN.decode("ascii")
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()


def _event(tenant,user,event,at):
    if not isinstance(event,str) or not event.startswith("q33c1:"):
        return proof_event(tenant,user,event,at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at<0:
        raise Unavailable()
    if event in ("q33c1:denied","q33c1:unavailable"):
        return
    f=event.split(":")
    if len(f)==3 and f[1]=="not_observed" and INTENT.fullmatch(f[2]):
        return
    if len(f)==4 and f[1]=="confirmed" and INTENT.fullmatch(f[2]) and HEX.fullmatch(f[3]):
        return
    raise Unavailable()


def initialize_document_reconciliation(path,mfa,ring,active,audit_key):
    _check_key(mfa,ring,audit_key)
    ring.get(active)
    instance=secrets.token_hex(16)
    _initialize(path,SCHEMA,lambda db:_configure_privacy(db,mfa,active,instance))
    return Checkpoint(instance,0,_sign(audit_key,b"genesis",[instance],domain=DOMAIN))


class DocumentReconciliationStore(DocumentProofStore):
    """Synthetic coordinator; reconciliation never signs or dispatches."""
    schema_version=SCHEMA
    audit_domain=DOMAIN
    _validate_audit_event=staticmethod(_event)

    def __init__(self,*args,receipt_reader:FamilyReceiptReader,**kwargs):
        super().__init__(*args,**kwargs)
        self._receipt_reader=receipt_reader

    def _verify(self,db,instance):
        checkpoint=super()._verify(db,instance)
        intents=self._intents(db)
        known={}
        for seq,at,tenant,user,event in db.execute(
                "SELECT id,at,tenant,username,event FROM identity_audit "
                "WHERE event LIKE 'q33c1:confirmed:%' OR event LIKE 'q33c1:not_observed:%' ORDER BY id"):
            fields=event.split(":")
            identifier=fields[2]
            item=intents.get((tenant,identifier))
            prepared=db.execute("SELECT id,at FROM identity_audit WHERE tenant=? AND username=? AND event=? ORDER BY id LIMIT 1",
                                (tenant,user,"q33b2:prepared:"+identifier)).fetchone()
            if (item is None or item["code"] not in RULES or item["version"]!=str(RULES[item["code"]][1])
                or item["state"]!="accepted" or item["reviewer"]!=user or prepared is None
                or seq<=prepared["id"] or at<prepared["at"]):
                raise Unavailable()
            key=(tenant,identifier)
            if fields[1]=="not_observed":
                if key in known:
                    raise Unavailable()
            else:
                if key in known and known[key]!=fields[3]:
                    raise Unavailable()
                known[key]=fields[3]
        return checkpoint

    def _historical_binding(self,db,p,identifier):
        item=self._intents(db).get((p.tenant,identifier))
        if (item is None or item["code"] not in RULES or item["version"]!=str(RULES[item["code"]][1])
            or item["state"]!="accepted" or item["reviewer"]!=p.user):
            return None
        op=_operation(item["code"])
        requester=db.execute("SELECT active,role,generation FROM identities WHERE tenant=? AND username=?",
                             (p.tenant,item["requester"])).fetchone()
        if (requester is None or requester["active"]!=1 or requester["generation"]!=item["generation"]
            or "enviar" not in allowed_actions(requester["role"],op.module)
            or not self._module_granted(db,p.tenant,item["requester"],op.module)
            or p.role not in role_candidates(op) or not self._module_granted(db,p.tenant,p.user,op.module)):
            return None
        accepted=db.execute(
            "SELECT a.id,t.tag FROM identity_audit a JOIN audit_chain_tags t ON t.id=a.id "
            "WHERE a.tenant=? AND a.username=? AND a.event=?",
            (p.tenant,p.user,"q32:review:"+identifier+":accepted")).fetchone()
        if accepted is None:
            return None
        prepared=db.execute("SELECT 1 FROM identity_audit WHERE tenant=? AND username=? AND event=? AND id>?",
                            (p.tenant,p.user,"q33b2:prepared:"+identifier,accepted["id"])).fetchone()
        if prepared is None:
            return None
        for user,event in db.execute("SELECT username,event FROM identity_audit WHERE tenant=? AND id>? ORDER BY id",
                                     (p.tenant,accepted["id"])):
            if (user in (p.user,item["requester"]) and event in REVOKING) or event in TENANT_REVOKING:
                return None
        return Review(p.tenant,item["record"],item["code"],int(item["version"]),identifier,self.checkpoint.instance,
                      accepted["tag"],item["requester"],p.user,"accepted")

    def reconcile_document(self,token,identifier):
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        result,error=None,Forbidden
        with self._transaction() as db:
            now=self._now()
            self._clock_guard(db,now)
            p=self._principal(db,token,now,"modulos.consultar")
            binding=self._historical_binding(db,p,identifier)
            event="q33c1:denied"
            if binding is not None:
                event,error="q33c1:unavailable",Unavailable
                known=db.execute("SELECT event FROM identity_audit WHERE tenant=? AND event LIKE ? ORDER BY id DESC LIMIT 1",
                                 (p.tenant,"q33c1:confirmed:"+identifier+":%")).fetchone()
                known_digest=None if known is None else known["event"].split(":")[3]
                try:
                    receipt=self._receipt_reader.read_receipt(p.tenant,identifier)
                    if receipt is None:
                        if known_digest is None:
                            result="not_observed"
                    else:
                        digest=receipt_digest(receipt,binding)
                        if known_digest is None or known_digest==digest:
                            result="confirmed"
                except Exception:
                    result=None
                end=self._now()
                self._clock_guard(db,end)
                if result is not None:
                    p=self._principal(db,token,end,"modulos.consultar")
                    if self._historical_binding(db,p,identifier)==binding:
                        event="q33c1:"+result+":"+identifier
                        if result=="confirmed":
                            event+=":"+digest
                        error=None
            self._audit(db,self._now(),p.tenant,p.user,event)
        if error is not None:
            raise error()
        return {"reconciliacao_sintetica":result,"somente_leitura":True,
                "nova_execucao":False,"rollback_confirmado":False,
                "autorizacao_de_execucao":False,"producao_autorizada":False}
