"""IND34-C3-B4: synthetic versioned recovery key policy and dual custody.

Metadata only, HMAC authenticated against a caller-retained latest tag.
No KMS, persistence of secret values, public route or automatic recovery.
"""
from dataclasses import asdict, dataclass, field, replace
import hashlib
import hmac
import json
from types import MappingProxyType
import re
import secrets

from app.identity import Unavailable

DOMAIN=b"QualityRPA/IND34-C3-B4/key-lifecycle/v1"
PURPOSES=("audit-chain","audit-evidence","joint-evidence","package-binding","pg-backup","sqlite-backup")
CUSTODIANS=("recovery","security")
MAX_VERSIONS=64
MAX_TIME=9_999_999_999
MAX_ISSUE=366*86400
MAX_RECOVERY=10*366*86400
APPROVAL_TTL=120


@dataclass(frozen=True)
class KeyRecord:
    purpose:str
    version:int
    fingerprint:str
    activated:int
    issue_until:int
    recover_until:int
    state:str
    retired_at:int|None=None
    revoked_at:int|None=None


@dataclass(frozen=True)
class Registry:
    instance:str
    revision:int
    updated:int
    prior_tag:str|None
    records:tuple[KeyRecord,...]
    tag:str=field(repr=False)


@dataclass(frozen=True)
class Binding:
    instance:str
    backup_digest:str
    created:int
    registry_tag:str=field(repr=False)
    refs:tuple[tuple[str,int,str],...]
    tag:str=field(repr=False)


@dataclass(frozen=True)
class Approval:
    role:str
    registry_tag:str=field(repr=False)
    backup_tag:str=field(repr=False)
    issued:int
    expires:int
    tag:str=field(repr=False)


class RecoveryKeys:
    def __init__(self,keys):
        self._keys=MappingProxyType(dict(keys))
    def __repr__(self):
        return "<RecoveryKeys redacted>"
    def get(self,purpose):
        if type(purpose) is not str or purpose not in PURPOSES:
            raise Unavailable()
        return self._keys[purpose]


def _hex(v):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{64}",v) is not None


def _int(v,low,high):
    return type(v) is int and low<=v<=high


def _key(k):
    if type(k) is not bytes or len(k)!=32:
        raise Unavailable()


def fingerprint(key):
    _key(key)
    return hashlib.sha256(DOMAIN+b"/fingerprint/"+key).hexdigest()


def _mac(key,kind,data):
    _key(key)
    raw=json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return hmac.new(key,DOMAIN+b"/"+kind+b"\0"+raw,hashlib.sha256).hexdigest()


def _record(r,updated):
    if (type(r) is not KeyRecord or type(r.purpose) is not str or r.purpose not in PURPOSES
            or not _int(r.version,1,MAX_VERSIONS) or not _hex(r.fingerprint)
            or not _int(r.activated,1,updated) or not _int(r.issue_until,r.activated+1,min(MAX_TIME,r.activated+MAX_ISSUE))
            or not _int(r.recover_until,r.issue_until,min(MAX_TIME,r.activated+MAX_RECOVERY))
            or type(r.state) is not str or r.state not in ("active","retired","revoked")):
        raise Unavailable()
    if r.state=="active" and (r.retired_at is not None or r.revoked_at is not None):
        raise Unavailable()
    if r.retired_at is not None and not _int(r.retired_at,r.activated,updated):
        raise Unavailable()
    if r.state=="retired" and (r.retired_at is None or r.revoked_at is not None):
        raise Unavailable()
    if r.state=="revoked" and not _int(r.revoked_at,r.retired_at if r.retired_at is not None else r.activated,updated):
        raise Unavailable()


def _registry_payload(instance,revision,updated,prior,records):
    if (not _hex(instance) or not _int(revision,1,999999999) or not _int(updated,1,MAX_TIME)
            or (revision==1 and prior is not None) or (revision>1 and not _hex(prior))
            or type(records) is not tuple or not len(PURPOSES)<=len(records)<=len(PURPOSES)*MAX_VERSIONS):
        raise Unavailable()
    fingerprints=set()
    groups={p:[] for p in PURPOSES}
    for r in records:
        _record(r,updated)
        if r.fingerprint in fingerprints:
            raise Unavailable()
        fingerprints.add(r.fingerprint)
        groups[r.purpose].append(r)
    if records!=tuple(sorted(records,key=lambda r:(r.purpose,r.version))):
        raise Unavailable()
    for rows in groups.values():
        if ([r.version for r in rows]!=list(range(1,len(rows)+1)) or not rows
                or any(r.state=="active" for r in rows[:-1])
                or any(a.activated>b.activated or a.retired_at is not None and a.retired_at>b.activated
                       for a,b in zip(rows,rows[1:]))):
            raise Unavailable()
    return {"instance":instance,"revision":revision,"updated":updated,"prior_tag":prior,"records":[asdict(r) for r in records]}


def _sign_registry(instance,revision,updated,prior,records,key):
    body=_registry_payload(instance,revision,updated,prior,records)
    return Registry(instance,revision,updated,prior,records,_mac(key,b"registry",body))


def verify_registry(registry,key,expected_tag):
    if type(registry) is not Registry or not _hex(registry.tag) or not _hex(expected_tag):
        raise Unavailable()
    actual=_sign_registry(registry.instance,registry.revision,registry.updated,registry.prior_tag,registry.records,key)
    if not hmac.compare_digest(actual.tag,registry.tag) or not hmac.compare_digest(registry.tag,expected_tag):
        raise Unavailable()


def initialize(keys,now,issue_until,recover_until,registry_key):
    _key(registry_key)
    if type(keys) is not dict or set(keys)!=set(PURPOSES):
        raise Unavailable()
    if any(fingerprint(k)==fingerprint(registry_key) for k in keys.values()):
        raise Unavailable()
    records=tuple(KeyRecord(p,1,fingerprint(keys[p]),now,issue_until,recover_until,"active") for p in PURPOSES)
    return _sign_registry(secrets.token_hex(32),1,now,None,records,registry_key)


def rotate(registry,expected_tag,registry_key,purpose,new_key,now,issue_until,recover_until):
    verify_registry(registry,registry_key,expected_tag)
    if type(purpose) is not str or purpose not in PURPOSES or not _int(now,registry.updated+1,MAX_TIME):
        raise Unavailable()
    fp=fingerprint(new_key)
    if fp==fingerprint(registry_key) or any(r.fingerprint==fp for r in registry.records):
        raise Unavailable()
    rows=[r for r in registry.records if r.purpose==purpose]
    if rows[-1].version>=MAX_VERSIONS:
        raise Unavailable()
    records=[replace(r,state="retired",retired_at=now) if r.purpose==purpose and r.state=="active" else r for r in registry.records]
    records.append(KeyRecord(purpose,rows[-1].version+1,fp,now,issue_until,recover_until,"active"))
    return _sign_registry(registry.instance,registry.revision+1,now,registry.tag,tuple(sorted(records,key=lambda r:(r.purpose,r.version))),registry_key)


def revoke(registry,expected_tag,registry_key,purpose,version,now):
    verify_registry(registry,registry_key,expected_tag)
    if type(purpose) is not str or purpose not in PURPOSES or not _int(version,1,MAX_VERSIONS) or not _int(now,registry.updated+1,MAX_TIME):
        raise Unavailable()
    target=next((r for r in registry.records if (r.purpose,r.version)==(purpose,version)),None)
    if target is None or target.state=="revoked":
        raise Unavailable()
    records=tuple(replace(r,state="revoked",revoked_at=now) if r==target else r for r in registry.records)
    return _sign_registry(registry.instance,registry.revision+1,now,registry.tag,records,registry_key)


def _binding_body(b):
    if (type(b) is not Binding or not _hex(b.instance) or not _hex(b.backup_digest) or not _hex(b.registry_tag)
            or not _int(b.created,1,MAX_TIME) or type(b.refs) is not tuple or len(b.refs)!=len(PURPOSES)):
        raise Unavailable()
    for p,ref in zip(PURPOSES,b.refs):
        if type(ref) is not tuple or len(ref)!=3 or ref[0]!=p or not _int(ref[1],1,MAX_VERSIONS) or not _hex(ref[2]):
            raise Unavailable()
    if len({ref[2] for ref in b.refs})!=len(PURPOSES):
        raise Unavailable()
    return {"instance":b.instance,"backup_digest":b.backup_digest,"created":b.created,"registry_tag":b.registry_tag,"refs":b.refs}


def bind_backup(registry,expected_tag,registry_key,backup_digest,now):
    verify_registry(registry,registry_key,expected_tag)
    if not _int(now,registry.updated,MAX_TIME):
        raise Unavailable()
    active=tuple(r for r in registry.records if r.state=="active")
    if len(active)!=len(PURPOSES) or any(not r.activated<=now<r.issue_until for r in active):
        raise Unavailable()
    b=Binding(registry.instance,backup_digest,now,registry.tag,tuple((r.purpose,r.version,r.fingerprint) for r in active),"")
    return replace(b,tag=_mac(registry_key,b"binding",_binding_body(b)))


def _verify_binding(binding,key,expected_tag):
    if type(binding) is not Binding or not _hex(binding.tag) or not _hex(expected_tag):
        raise Unavailable()
    if not hmac.compare_digest(_mac(key,b"binding",_binding_body(binding)),binding.tag) or not hmac.compare_digest(binding.tag,expected_tag):
        raise Unavailable()


def _approval_body(a):
    if (type(a) is not Approval or a.role not in CUSTODIANS or not _hex(a.registry_tag) or not _hex(a.backup_tag)
            or not _int(a.issued,1,MAX_TIME) or not _int(a.expires,a.issued+1,min(MAX_TIME,a.issued+APPROVAL_TTL))):
        raise Unavailable()
    return {"role":a.role,"registry_tag":a.registry_tag,"backup_tag":a.backup_tag,"issued":a.issued,"expires":a.expires}


def approve(role,custodian_key,registry_tag,backup_tag,now):
    """Synthetic custodian signing adapter; no claim of actual human authentication."""
    a=Approval(role,registry_tag,backup_tag,now,now+APPROVAL_TTL,"")
    return replace(a,tag=_mac(custodian_key,b"approval",_approval_body(a)))


def resolve_recovery(registry,expected_registry_tag,registry_key,binding,expected_binding_tag,
                     approvals,custodian_keys,material,now,*,observed_backup_digest):
    """Resolve exact historical versions only for explicitly approved recovery."""
    verify_registry(registry,registry_key,expected_registry_tag)
    _verify_binding(binding,registry_key,expected_binding_tag)
    if (binding.instance!=registry.instance or not _hex(observed_backup_digest) or not hmac.compare_digest(binding.backup_digest,observed_backup_digest)):
        raise Unavailable()
    if (not _int(now,max(registry.updated,binding.created),MAX_TIME) or type(approvals) is not tuple
            or len(approvals)!=len(CUSTODIANS) or type(custodian_keys) is not dict or set(custodian_keys)!=set(CUSTODIANS)
            or type(material) is not dict):
        raise Unavailable()
    control={fingerprint(registry_key),*(fingerprint(k) for k in custodian_keys.values())}
    if len(control)!=3 or control.intersection(r.fingerprint for r in registry.records):
        raise Unavailable()
    roles=set()
    for a in approvals:
        body=_approval_body(a)
        if (a.role in roles or not _hex(a.tag) or a.registry_tag!=registry.tag or a.backup_tag!=binding.tag
                or not max(binding.created,registry.updated)<=a.issued<=now<a.expires
                or not hmac.compare_digest(_mac(custodian_keys[a.role],b"approval",body),a.tag)):
            raise Unavailable()
        roles.add(a.role)
    resolved={}
    for p,v,fp in binding.refs:
        r=next((x for x in registry.records if (x.purpose,x.version)==(p,v)),None)
        if (r is None or r.fingerprint!=fp or r.state=="revoked" or not r.activated<=binding.created<r.issue_until
                or r.retired_at is not None and binding.created>=r.retired_at or now>=r.recover_until):
            raise Unavailable()
        k=material.get((p,v))
        if k is None or not hmac.compare_digest(fingerprint(k),fp):
            raise Unavailable()
        resolved[p]=k
    return RecoveryKeys(resolved)

def registry_json(registry):
    """Serialize metadata only, not secret values or a trusted anchor."""
    if type(registry) is not Registry or not _hex(registry.tag):
        raise Unavailable()
    _registry_payload(registry.instance,registry.revision,registry.updated,registry.prior_tag,registry.records)
    raw=json.dumps(asdict(registry),sort_keys=True,separators=(",",":"))
    if len(raw)>256*1024:
        raise Unavailable()
    return raw


def parse_registry(raw):
    """Strict bounded metadata parser. Call verify_registry with external tag."""
    if type(raw) is not str or not 1<=len(raw)<=256*1024 or not raw.isascii():
        raise Unavailable()
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:
                raise Unavailable()
            result[k]=v
        return result
    try:
        d=json.loads(raw,object_pairs_hook=unique)
        if type(d) is not dict or set(d)!={"instance","revision","updated","prior_tag","records","tag"} or type(d["records"]) is not list:
            raise Unavailable()
        r=Registry(d["instance"],d["revision"],d["updated"],d["prior_tag"],tuple(KeyRecord(**x) for x in d["records"]),d["tag"])
        registry_json(r)
        return r
    except Exception:
        raise Unavailable() from None
