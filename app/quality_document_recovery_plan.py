"""IND34-B2: authenticated, read-only recovery comparison; no promotion."""
from dataclasses import asdict,dataclass,field
import hashlib
import hmac
import json
import re

from app.audit_integrity import Checkpoint
from app.identity import Unavailable

DOMAIN=b"QualityRPA/IND34-B2/recovery-inventory/v1"
TENANTS=("DEMO-A","DEMO-B")
STATES=("active","retired","revoked")
LIMIT=256


@dataclass(frozen=True)
class Observation:
    tenant:str
    intent:str
    digest:str|None=field(repr=False)


@dataclass(frozen=True)
class KeyState:
    tenant:str
    version:int
    state:str


@dataclass(frozen=True)
class Snapshot:
    checkpoint:Checkpoint
    receipts:tuple
    keys:tuple


@dataclass(frozen=True)
class Evidence:
    cutoff:Snapshot
    latest:Snapshot
    tag:str=field(repr=False)


def _hex(value,n):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",value) is not None


def _observations(items):
    if type(items) is not tuple or not 1<=len(items)<=LIMIT:
        raise Unavailable()
    result={}
    for r in items:
        if (type(r) is not Observation or r.tenant not in TENANTS or type(r.tenant) is not str
            or not _hex(r.intent,32) or (r.digest is not None and not _hex(r.digest,64))):
            raise Unavailable()
        k=(r.tenant,r.intent)
        if k in result:
            raise Unavailable()
        result[k]=r.digest
    if list(result)!=sorted(result):
        raise Unavailable()
    return result


def _keys(items):
    if type(items) is not tuple or not 1<=len(items)<=LIMIT:
        raise Unavailable()
    result={}
    active=set()
    for k in items:
        if (type(k) is not KeyState or type(k.tenant) is not str or k.tenant not in TENANTS
            or type(k.version) is not int or not 1<=k.version<=999_999_999
            or type(k.state) is not str or k.state not in STATES):
            raise Unavailable()
        ref=(k.tenant,k.version)
        if ref in result or (k.state=="active" and k.tenant in active):
            raise Unavailable()
        if k.state=="active":
            active.add(k.tenant)
        result[ref]=k.state
    if list(result)!=sorted(result) or {k[0] for k in result}!=set(TENANTS):
        raise Unavailable()
    return result


def _snapshot(s):
    if type(s) is not Snapshot:
        raise Unavailable()
    c=s.checkpoint
    if (type(c) is not Checkpoint or not _hex(c.instance,32) or not _hex(c.head,64)
        or type(c.count) is not int or not 0<=c.count<=10000):
        raise Unavailable()
    return _observations(s.receipts),_keys(s.keys)


def _canonical(cutoff,latest):
    old,old_keys=_snapshot(cutoff)
    new,new_keys=_snapshot(latest)
    if (cutoff.checkpoint.instance!=latest.checkpoint.instance
        or cutoff.checkpoint.count>=latest.checkpoint.count
        or cutoff.checkpoint.head==latest.checkpoint.head or set(old)!=set(new)
        or not set(old_keys)<=set(new_keys)):
        raise Unavailable()
    # Historical signed receipts cannot change or disappear from the source.
    if any(value is not None and new[k]!=value for k,value in old.items()):
        raise Unavailable()
    # A terminal key cannot reappear as active or change terminal state.
    if any(state!="active" and new_keys[k]!=state for k,state in old_keys.items()):
        raise Unavailable()
    return DOMAIN+b"\x00"+json.dumps({"cutoff":asdict(cutoff),"latest":asdict(latest)},
        sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def seal(cutoff,latest,key):
    if type(key) is not bytes or len(key)!=32:
        raise Unavailable()
    tag=hmac.new(key,_canonical(cutoff,latest),hashlib.sha256).hexdigest()
    return Evidence(cutoff,latest,tag)


def compare(evidence,key,expected_tag,restored,restored_keys,*,writer_logins_disabled):
    """Classify known receipts and flag key-history gaps; never replay."""
    if type(evidence) is not Evidence or not _hex(expected_tag,64) or not _hex(evidence.tag,64):
        raise Unavailable()
    actual=seal(evidence.cutoff,evidence.latest,key)
    if not hmac.compare_digest(actual.tag,evidence.tag) or not hmac.compare_digest(evidence.tag,expected_tag):
        raise Unavailable()
    old,old_keys=_snapshot(evidence.cutoff)
    new,new_keys=_snapshot(evidence.latest)
    current=_observations(restored)
    current_keys=_keys(restored_keys)
    if set(current)!=set(old):
        raise Unavailable()
    if writer_logins_disabled is not True or any(s=="active" for s in current_keys.values()):
        raise Unavailable()
    rows=[]
    for k,value in current.items():
        if value is not None and value!=old[k]:
            status="unexpected_or_changed"
        elif old[k] is not None and value is None:
            status="missing_pre_cutoff"
        elif old[k] is not None:
            status="preserved"
        elif new[k] is not None:
            status="confirmed_after_cutoff_missing"
        else:
            status="not_observed"
        rows.append((k[0],k[1],status))
    # Keep explicit historical differences even if quarantine has revoked
    # the restored active key. Never infer a safe key version to re-enable.
    gaps=tuple((t,v,new_keys.get((t,v)),current_keys.get((t,v)))
               for t,v in sorted(set(new_keys)|set(current_keys))
               if new_keys.get((t,v))!=current_keys.get((t,v)))
    return {"rows":tuple(rows),"key_history_gaps":gaps,
            "manual_review_required":True,"automatic_replay":False,
            "writer_reactivation":False,"production":"BLOCKED"}
