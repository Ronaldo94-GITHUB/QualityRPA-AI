"""IND34-C2-B1: authenticated synthetic review of a read-only inventory.

Trusted inventory adapter required. The review is evidence, not a disposal
capability. No PostgreSQL writer, HTTP route or production authorization.
"""
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import re
import secrets
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Denied, Forbidden, Limited, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _sign
from app.identity_mfa import TOTP_RE
from app.privacy_controls import _configure_privacy
from app.quality_document_retention import Policy, Revision, TENANTS, plan_retention
from app.quality_review import QualityReviewStore, _quality_event, INTENT, NUMBER, FAIL_WINDOW, MAX_FAILURES
from app.quality_target import REVOKING

SCHEMA = 17
DOMAIN = b"QualityRPA/IND34-C2-B1/retention-review/v1"
PREFIX = "q34r:"
MODULE = "auditorias-qualidade"
TTL = 600
APPROVAL_TTL = 120
HEX = re.compile(r"[a-f0-9]{64}")
STATIC = frozenset(PREFIX+s for s in ("denied","unavailable","factor_denied","factor_limited"))


@dataclass(frozen=True)
class Inventory:
    policy: Policy
    revisions: tuple[Revision, ...]
    # Zero denotes absence of an event. Every observed change must advance
    # its version even when the final hold state returns to its former value.
    hold_versions: tuple[tuple[str, int], ...]
    complete: bool


class InventoryReader(Protocol):
    def read(self, tenant: str) -> Inventory: ...


def candidate(snapshot, tenant, now):
    if (type(snapshot) is not Inventory or type(snapshot.policy) is not Policy
            or snapshot.policy.tenant != tenant or tenant not in TENANTS
            or snapshot.complete is not True or type(snapshot.hold_versions) is not tuple):
        raise Unavailable()
    # Hypothetical authorization is used only to calculate candidates; it is
    # never returned as an operational permission.
    plan = plan_retention(snapshot.policy, datetime.fromtimestamp(now, timezone.utc).date(),
                          snapshot.revisions, inventory_complete=True, review_authorized=True)
    versions = {}
    for entry in snapshot.hold_versions:
        if (type(entry) is not tuple or len(entry)!=2 or type(entry[0]) is not str
                or type(entry[1]) is not int or not 0<=entry[1]<=999999999 or entry[0] in versions):
            raise Unavailable()
        versions[entry[0]]=entry[1]
    if set(versions)!={r.record for r in snapshot.revisions} or any(
            versions[r.record]==0 and r.hold!="unknown" for r in snapshot.revisions):
        raise Unavailable()
    data = json.dumps([plan.digest, sorted(versions.items())], separators=(",", ":")).encode()
    digest = hashlib.sha256(DOMAIN+b"\0"+data).hexdigest()
    records = tuple(d.record for d in plan.decisions if d.status=="eligible_for_manual_review")
    if not records:
        raise Forbidden()
    return digest, records


def _event(tenant,user,event,at):
    if not isinstance(event,str) or not event.startswith(PREFIX):
        return _quality_event(tenant,user,event,at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if tenant not in TENANTS or type(at) is not int or at<0 or len(event)>150:
        raise Unavailable()
    if event in STATIC:
        return
    f=event.split(":")
    if len(f)==5 and f[1]=="request" and INTENT.fullmatch(f[2]) and HEX.fullmatch(f[3]) and NUMBER.fullmatch(f[4]):
        return
    if len(f)==3 and f[1] in ("inspect","observe") and INTENT.fullmatch(f[2]):
        return
    if len(f)==5 and f[1]=="decision" and INTENT.fullmatch(f[2]) and f[3] in ("accepted","rejected") and NUMBER.fullmatch(f[4]):
        return
    raise Unavailable()


def initialize_retention_review(path,mfa,ring,active,audit_key):
    _check_key(mfa,ring,audit_key)
    ring.get(active)
    instance=secrets.token_hex(16)
    _initialize(path,SCHEMA,lambda db:_configure_privacy(db,mfa,active,instance))
    return Checkpoint(instance,0,_sign(audit_key,b"genesis",[instance],domain=DOMAIN))


class RetentionReviewStore(QualityReviewStore):
    schema_version=SCHEMA
    audit_domain=DOMAIN
    _validate_audit_event=staticmethod(_event)

    def __init__(self,*args,reader:InventoryReader,**kwargs):
        super().__init__(*args,**kwargs)
        if not callable(getattr(reader,"read",None)):
            raise Unavailable()
        self._retention_reader=reader

    @staticmethod
    def _retention_intents(db):
        items={}
        for seq,at,tenant,user,event in db.execute("SELECT id,at,tenant,username,event FROM identity_audit WHERE event LIKE 'q34r:%' ORDER BY id"):
            if event in STATIC:
                continue
            f=event.split(":")
            key=(tenant,f[2])
            if f[1]=="request":
                if key in items:
                    raise Unavailable()
                items[key]=dict(requester=user,generation=int(f[4]),digest=f[3],created=at,
                                sequence=seq,state="pending",inspected=set())
                continue
            item=items.get(key)
            if item is None or user==item["requester"] or not item["created"]<=at<item["created"]+TTL:
                raise Unavailable()
            if f[1]=="inspect" and item["state"]=="pending":
                item["inspected"].add(user)
            elif f[1]=="decision" and item["state"]=="pending" and user in item["inspected"]:
                item.update(state=f[3],reviewer=user,reviewer_generation=int(f[4]),decided=at)
            elif (f[1]=="observe" and item["state"]=="accepted" and item["reviewer"]==user
                  and item["decided"]<=at<item["decided"]+APPROVAL_TTL):
                pass
            else:
                raise Unavailable()
        return items

    def _verify(self,db,instance):
        result=super()._verify(db,instance)
        self._retention_intents(db)
        return result

    def _generation(self,db,tenant,user,role):
        row=db.execute("SELECT active,role,generation FROM identities WHERE tenant=? AND username=?",(tenant,user)).fetchone()
        if (row is None or row["active"]!=1 or row["role"]!=role
                or not self._module_granted(db,tenant,user,MODULE)):
            return None
        return row["generation"]

    def _valid(self,db,p,item,now,accepted=False):
        if (item is None or p.role!="gestor" or p.user==item["requester"]
                or item["state"]!=("accepted" if accepted else "pending")
                or not item["created"]<=now<item["created"]+TTL
                or self._generation(db,p.tenant,item["requester"],"analista")!=item["generation"]
                or self._generation(db,p.tenant,p.user,"gestor") is None):
            return False
        if accepted and (item["reviewer"]!=p.user or not item["decided"]<=now<item["decided"]+APPROVAL_TTL
                         or self._generation(db,p.tenant,p.user,"gestor")!=item["reviewer_generation"]):
            return False
        for user,event in db.execute("SELECT username,event FROM identity_audit WHERE tenant=? AND id>?",
                                    (p.tenant,item["sequence"])):
            if (user in (p.user,item["requester"]) and event in REVOKING
                    or event in ("tenant_suspended_sessions_revoked","tenant_retired_sessions_revoked",
                                 "tenant_active_sessions_revoked")):
                return False
        return True

    def _read_candidate(self,tenant,now):
        try:
            return candidate(self._retention_reader.read(tenant),tenant,now)
        except Forbidden:
            raise
        except Exception:
            raise Unavailable() from None

    @staticmethod
    def _response(identifier,digest,records,state):
        return {"intent":identifier,"digest":digest,"candidate_records":records,"state":state,
                "disposal_authorized":False,"automatic_deletion":False,"production":False}

    def request_retention(self,token):
        result=None
        error=Forbidden
        with self._transaction() as db:
            now=self._now()
            self._clock_guard(db,now)
            p=self._principal(db,token,now,"modulos.consultar")
            generation=self._generation(db,p.tenant,p.user,"analista")
            event=PREFIX+"denied"
            if generation is not None:
                try:
                    digest,records=self._read_candidate(p.tenant,now)
                    end=self._now()
                    self._clock_guard(db,end)
                    self._principal(db,token,end,"modulos.consultar")
                    if now<=end<now+TTL and datetime.fromtimestamp(now,timezone.utc).date()==datetime.fromtimestamp(end,timezone.utc).date():
                        items=self._retention_intents(db)
                        if not any(t==p.tenant and x["digest"]==digest and x["state"] in ("pending","accepted")
                                   and end<x["created"]+TTL for (t,_),x in items.items()):
                            identifier=secrets.token_hex(16)
                            if (p.tenant,identifier) in items:
                                raise Unavailable()
                            event=f"{PREFIX}request:{identifier}:{digest}:{generation}"
                            result=self._response(identifier,digest,records,"pending")
                            error=None
                    now=end
                except (Forbidden,Unavailable) as exc:
                    error=type(exc)
                    event=PREFIX+("unavailable" if isinstance(exc,Unavailable) else "denied")
            self._audit(db,now,p.tenant,p.user,event)
        if error:
            raise error()
        return result

    def inspect_retention(self,token,identifier):
        return self._review_action(token,identifier,"inspect")

    def decide_retention(self,token,identifier,digest,decision,confirm,code):
        if (type(digest) is not str or not HEX.fullmatch(digest) or type(decision) is not str
                or decision not in ("accepted","rejected") or confirm is not True):
            raise Forbidden()
        return self._review_action(token,identifier,"decision",digest,decision,code)

    def observe_retention(self,token,identifier):
        return self._review_action(token,identifier,"observe")

    def _review_action(self,token,identifier,action,expected=None,decision=None,code=None):
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        result=None
        error=Forbidden
        with self._transaction() as db:
            now=self._now()
            self._clock_guard(db,now)
            p=self._principal(db,token,now,"modulos.consultar")
            item=self._retention_intents(db).get((p.tenant,identifier))
            event=PREFIX+"denied"
            if self._valid(db,p,item,now,action=="observe"):
                try:
                    digest,records=self._read_candidate(p.tenant,now)
                    end=self._now()
                    self._clock_guard(db,end)
                    self._principal(db,token,end,"modulos.consultar")
                    if (now<=end and datetime.fromtimestamp(now,timezone.utc).date()==datetime.fromtimestamp(end,timezone.utc).date()
                            and self._valid(db,p,item,end,action=="observe") and digest==item["digest"]):
                        if action in ("inspect","observe"):
                            event=f"{PREFIX}{action}:{identifier}"
                            result=self._response(identifier,digest,records,item["state"])
                        elif p.user in item["inspected"] and expected==digest:
                            failures=db.execute("SELECT count(*) FROM identity_audit WHERE tenant=? AND username=? AND at>=? AND event=?",
                                                (p.tenant,p.user,end-FAIL_WINDOW,PREFIX+"factor_denied")).fetchone()[0]
                            if failures>=MAX_FAILURES:
                                event,error=PREFIX+"factor_limited",Limited
                            else:
                                row=db.execute("SELECT * FROM identities WHERE tenant=? AND username=?",(p.tenant,p.user)).fetchone()
                                if type(code) is str and TOTP_RE.fullmatch(code) and self._consume_login_factor(db,row,code,end):
                                    event=f"{PREFIX}decision:{identifier}:{decision}:{row['generation']}"
                                    result=self._response(identifier,digest,records,decision)
                                else:
                                    event,error=PREFIX+"factor_denied",Denied
                    if result is not None:
                        error=None
                    now=end
                except (Forbidden,Unavailable) as exc:
                    error=type(exc)
                    event=PREFIX+("unavailable" if isinstance(exc,Unavailable) else "denied")
            self._audit(db,now,p.tenant,p.user,event)
        if error:
            raise error()
        return result
