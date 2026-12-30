"""IND33-B2A: authenticated synthetic review -> short-lived signed candidate.

No database executor, network, HTTP route or runtime write permission.
"""
from dataclasses import asdict, dataclass, field
import hashlib
import hmac
import json
import secrets
from types import MappingProxyType
from typing import Protocol

from app.audit_integrity import Checkpoint
from app.identity import Forbidden, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _sign
from app.privacy_controls import _configure_privacy
from app.quality_document_lifecycle import HEX, RULES, TENANTS, Review, _review
from app.quality_review import INTENT, TTL
from app.quality_target import QualityTargetStore, _target_event
from app.quality_versioned_proof import KeyVersion

SCHEMA = 15
DOMAIN = b"QualityRPA/IND33-B2A/document-proof-candidate/v1"
VALIDITY = 20


@dataclass(frozen=True)
class DocumentProof:
    review: Review = field(repr=False)
    key_version: int
    issued: int
    expires: int
    mac: str = field(repr=False)


def payload(review, version, issued, expires):
    _review(review)
    if (type(version) is not int or not 1 <= version <= 999_999_999
            or type(issued) is not int or type(expires) is not int
            or not 0 < issued < expires <= 9_999_999_999
            or expires-issued > VALIDITY):
        raise Forbidden()
    return json.dumps({"domain": DOMAIN.decode("ascii"), "review": asdict(review),
                       "version": version, "issued": issued, "expires": expires},
                      sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


class DocumentProofIssuer(Protocol):
    """Trusted server-side dependency, never configured from request data."""
    def issue(self, review: Review, now: int, deadline: int) -> DocumentProof: ...


def validate_issued(proof, review, issued, deadline):
    if (type(proof) is not DocumentProof or type(proof.mac) is not str or not HEX.fullmatch(proof.mac)
            or proof.review!=review or type(proof.issued) is not int or proof.issued!=issued
            or type(proof.expires) is not int or proof.expires!=min(issued+VALIDITY,deadline)):
        raise Unavailable()
    try:
        payload(proof.review,proof.key_version,proof.issued,proof.expires)
    except Forbidden:
        raise Unavailable() from None
    return proof


class DocumentSigner:
    """Trusted test-only signer snapshot; not a public signing endpoint."""
    def __init__(self, keys):
        if set(keys) != TENANTS:
            raise Unavailable()
        if any(type(k) is not KeyVersion or type(k.version) is not int
               or not 1 <= k.version <= 999_999_999 or type(k.key) is not bytes
               or len(k.key) != 32 for k in keys.values()):
            raise Unavailable()
        if len({k.key for k in keys.values()}) != len(TENANTS):
            raise Unavailable()
        self._keys = MappingProxyType(dict(keys))

    def __repr__(self):
        return "<DocumentSigner redacted>"

    def issue(self, review, now, deadline):
        _review(review)
        if type(now) is not int or type(deadline) is not int or not now < deadline:
            raise Forbidden()
        key = self._keys[review.tenant]
        expires = min(now + VALIDITY, deadline)
        data = payload(review,key.version,now,expires)
        return DocumentProof(review,key.version,now,expires,hmac.new(key.key,data,hashlib.sha256).hexdigest())

    def verify(self, proof, now):
        """Offline signature verification against this active key snapshot only."""
        if type(proof) is not DocumentProof or type(now) is not int:
            return False
        if type(proof.mac) is not str or not HEX.fullmatch(proof.mac):
            return False
        try:
            data = payload(proof.review,proof.key_version,proof.issued,proof.expires)
            key = self._keys[proof.review.tenant]
        except Forbidden:
            return False
        return (key.version == proof.key_version and proof.issued <= now < proof.expires
                and hmac.compare_digest(proof.mac,hmac.new(key.key,data,hashlib.sha256).hexdigest()))


def _event(tenant,user,event,at):
    if not isinstance(event,str) or not event.startswith("q33b2:"):
        return _target_event(tenant,user,event,at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at < 0:
        raise Unavailable()
    if event in ("q33b2:denied","q33b2:unavailable"):
        return
    f = event.split(":")
    if len(f)==3 and f[1]=="prepared" and INTENT.fullmatch(f[2]):
        return
    raise Unavailable()


def initialize_document_proof(path,mfa,ring,active,audit_key):
    _check_key(mfa,ring,audit_key)
    ring.get(active)
    instance=secrets.token_hex(16)
    _initialize(path,SCHEMA,lambda db:_configure_privacy(db,mfa,active,instance))
    return Checkpoint(instance,0,_sign(audit_key,b"genesis",[instance],domain=DOMAIN))


class DocumentProofStore(QualityTargetStore):
    """Build a signed candidate only from the authenticated audit history.

    The returned object is internal to this lab. No caller-supplied review
    binding is consumed by this store; only trusted configured issuers are used.
    """
    schema_version=SCHEMA
    audit_domain=DOMAIN
    _validate_audit_event=staticmethod(_event)

    def __init__(self,*args,signer:DocumentProofIssuer,**kwargs):
        super().__init__(*args,reader=None,**kwargs)
        if not callable(getattr(signer,"issue",None)):
            raise Unavailable()
        self._signer=signer

    def _verify(self,db,instance):
        checkpoint=super()._verify(db,instance)
        intents=self._intents(db)
        for seq,at,tenant,user,event in db.execute(
                "SELECT id,at,tenant,username,event FROM identity_audit WHERE event LIKE 'q33b2:prepared:%'"):
            identifier=event.split(":")[2]
            item=intents.get((tenant,identifier))
            accepted=db.execute("SELECT id,at FROM identity_audit WHERE tenant=? AND username=? AND event=?",
                                (tenant,user,"q32:review:"+identifier+":accepted")).fetchone()
            if (item is None or item["code"] not in RULES or item["version"]!=str(RULES[item["code"]][1])
                    or item["state"]!="accepted" or item["reviewer"]!=user
                    or not item["created"]<=at<item["created"]+TTL
                    or accepted is None or seq<=accepted["id"] or at<accepted["at"]):
                raise Unavailable()
        return checkpoint

    def prepare_document(self,token,identifier):
        if type(identifier) is not str or not INTENT.fullmatch(identifier):
            raise Forbidden()
        proof,error=None,Forbidden
        with self._transaction() as db:
            now=self._now()
            self._clock_guard(db,now)
            p=self._principal(db,token,now,"modulos.consultar")
            current=self._current_review(db,p,identifier,now)
            event="q33b2:denied"
            if current is not None:
                item,_=current
                if item["code"] in RULES and item["version"]==str(RULES[item["code"]][1]):
                    accepted=db.execute(
                        "SELECT t.tag FROM identity_audit a JOIN audit_chain_tags t ON t.id=a.id "
                        "WHERE a.tenant=? AND a.username=? AND a.event=?",
                        (p.tenant,p.user,"q32:review:"+identifier+":accepted")).fetchone()
                    if accepted is None:
                        raise Unavailable()
                    binding=Review(p.tenant,item["record"],item["code"],int(item["version"]),identifier,
                                   self.checkpoint.instance,accepted["tag"],item["requester"],p.user,"accepted")
                    end=self._now()
                    self._clock_guard(db,end)
                    if now<=end<item["created"]+TTL:
                        self._principal(db,token,end,"modulos.consultar")
                        if self._current_review(db,p,identifier,end) is not None:
                            deadline=item["created"]+TTL
                            try:
                                candidate=validate_issued(self._signer.issue(binding,end,deadline),binding,end,deadline)
                            except Exception:
                                candidate=None
                            finished=self._now()
                            self._clock_guard(db,finished)
                            if candidate is not None and end<=finished<candidate.expires:
                                self._principal(db,token,finished,"modulos.consultar")
                                if self._current_review(db,p,identifier,finished) is not None:
                                    proof=candidate
                                    event,error="q33b2:prepared:"+identifier,None
                            if proof is None:
                                event,error="q33b2:unavailable",Unavailable
                            end=finished
                    now=end
            self._audit(db,now,p.tenant,p.user,event)
        if error is not None:
            raise error()
        return proof
