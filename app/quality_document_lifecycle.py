"""IND33-A offline synthetic document lifecycle.

Pure domain planning only. Accepts prevalidated synthetic review bindings for
testing; does not authenticate, sign, persist, route or dispatch an operation.
"""
from dataclasses import asdict, dataclass
import hashlib
import json
import re
from types import MappingProxyType

from app.identity import Forbidden,Unavailable,_validate_demo
from app.quality_pilot_contract import lookup
from app.quality_review import INTENT,RECORD,REVIEW_OPS

TENANTS=frozenset(("DEMO-A","DEMO-B"))
RULES=MappingProxyType({
    "doc-approve":("rascunho",1,"vigente",2),
    "doc-reject":("rascunho",1,"rejeitada",2),
    "doc-obsolete":("vigente",2,"obsoleta",3),
})
MAX_DOCUMENTS=256
MAX_EVENTS=512
HEX=re.compile(r"[a-f0-9]{64}")


@dataclass(frozen=True)
class Document:
    tenant: str
    record: str
    author: str


@dataclass(frozen=True)
class Review:
    tenant: str
    record: str
    operation: str
    expected_version: int
    intent: str
    instance: str
    acceptance_tag: str
    requester: str
    reviewer: str
    human_decision: str


@dataclass(frozen=True)
class Decision:
    review: Review
    from_state: str
    from_version: int
    to_state: str
    to_version: int
    binding_sha256: str


@dataclass(frozen=True)
class Snapshot:
    tenant: str
    record: str
    version: int
    state: str


@dataclass(frozen=True)
class Plan:
    receipt: Decision
    snapshot: Snapshot
    replay: bool
    # A proposed offline result is deliberately never authority to execute.
    execution_authorized: bool=False
    persisted: bool=False


def _person(value):
    if type(value) is not str:
        raise Forbidden()
    try:
        _validate_demo(value)
    except ValueError:
        raise Forbidden() from None


def _id(tenant,record):
    if type(tenant) is not str or tenant not in TENANTS or type(record) is not str or not RECORD.fullmatch(record):
        raise Forbidden()


def _rule(code):
    if type(code) is not str or code not in RULES:
        raise Forbidden()
    path,command=REVIEW_OPS[code]
    op=lookup("POST",path,command)
    rule=RULES[code]
    if (op.module!="auditorias-qualidade" or op.action!="revisar" or op.states!=(rule[0],)
        or "author_not_reviewer" not in op.requirements):
        raise Unavailable()
    return rule


def _review(r):
    if type(r) is not Review:
        raise Forbidden()
    _id(r.tenant,r.record)
    _person(r.requester)
    _person(r.reviewer)
    rule=_rule(r.operation)
    if (r.requester==r.reviewer or type(r.expected_version) is not int
        or r.expected_version!=rule[1] or type(r.human_decision) is not str or r.human_decision!="accepted"):
        raise Forbidden()
    for value,pattern in ((r.intent,INTENT),(r.instance,INTENT),(r.acceptance_tag,HEX)):
        if type(value) is not str or not pattern.fullmatch(value):
            raise Forbidden()
    return rule


def _decision(r):
    start,v,end,w=_review(r)
    # Correlation digest only; does NOT authenticate a provided review/tag.
    payload=json.dumps({"domain":"QualityRPA/IND33-A/document-transition/v1","review":asdict(r),
                        "from_state":start,"from_version":v,"to_state":end,"to_version":w},
                       separators=(",",":"),sort_keys=True,ensure_ascii=True).encode("ascii")
    return Decision(r,start,v,end,w,hashlib.sha256(payload).hexdigest())


def replay_history(documents,events):
    """Reconstruct synthetic snapshots and detect mismatched receipts.

    Receipt order is supplied by trusted storage; no signature or durable
    append-only guarantee is furnished by this offline model.
    """
    if type(documents) is not tuple or type(events) is not tuple or len(documents)>MAX_DOCUMENTS or len(events)>MAX_EVENTS:
        raise Unavailable()
    owners={}
    state={}
    receipts={}
    try:
        for doc in documents:
            if type(doc) is not Document:
                raise Forbidden()
            _id(doc.tenant,doc.record)
            _person(doc.author)
            k=(doc.tenant,doc.record)
            if k in owners:
                raise Forbidden()
            owners[k]=doc.author
            state[k]=Snapshot(*k,1,"rascunho")
        for event in events:
            if (type(event) is not Decision or type(event.from_version) is not int or type(event.to_version) is not int
                or type(event.from_state) is not str or type(event.to_state) is not str
                or type(event.binding_sha256) is not str):
                raise Forbidden()
            r=event.review
            expected=_decision(r)
            if event!=expected:
                raise Forbidden()
            k=(r.tenant,r.record)
            key=(r.tenant,r.intent)
            current=state.get(k)
            if (current is None or key in receipts or owners[k]!=r.requester
                or (current.state,current.version)!=(event.from_state,event.from_version)):
                raise Forbidden()
            state[k]=Snapshot(*k,event.to_version,event.to_state)
            receipts[key]=event
    except Forbidden:
        raise Unavailable() from None
    return MappingProxyType(state),MappingProxyType(receipts),MappingProxyType(owners)


def plan_document_decision(documents,events,review):
    """Return immutable proposed receipt or exact replay, without mutating history."""
    new=_decision(review)
    state,receipts,owners=replay_history(documents,events)
    k=(review.tenant,review.record)
    key=(review.tenant,review.intent)
    if k not in state or owners[k]!=review.requester:
        raise Forbidden()
    current=state[k]
    if key in receipts:
        if receipts[key]!=new:
            raise Forbidden()
        # Preserve original receipt; report latest observed snapshot.
        return Plan(receipts[key],current,True)
    if len(events)>=MAX_EVENTS:
        raise Unavailable()
    if (current.state,current.version)!=(new.from_state,new.from_version):
        raise Forbidden()
    return Plan(new,Snapshot(*k,new.to_version,new.to_state),False)
