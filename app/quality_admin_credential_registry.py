"""B13: versioned, checkpoint-anchored administrative credential metadata.

Dual lifecycle authorities can replace or revoke a role credential. Retired
fingerprints are never accepted again. This component is not yet wired into the
schema-3 custody gate; service integration requires a new bound profile.
"""
from contextlib import contextmanager
from dataclasses import dataclass,asdict,field
import hashlib
import hmac
import json

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor,_checkpoint,_hex,_key,MAX_TIME
from app.quality_custody_repair import ROLES
from app.quality_recovery_key_lifecycle import fingerprint
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B13/admin-lifecycle/v1"
AUTHORITIES=("credential-admin","security-officer")
TTL=120
LIMIT=128


def _canonical(body):
    return json.dumps(body,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def _mac(key,kind,body):
    _key(key)
    return hmac.new(key,DOMAIN+b"/"+kind+b"\0"+_canonical(body),hashlib.sha256).hexdigest()


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise Unavailable()
        result[k]=v
    return result


@dataclass(frozen=True)
class ChangePlan:
    previous:Checkpoint
    role:str
    action:str
    replacement_fingerprint:str|None
    planned_at:int


@dataclass(frozen=True)
class ChangeApproval:
    authority:str
    plan_digest:str
    issued:int
    tag:str=field(repr=False)


def _plan_body(plan):
    if type(plan) is not ChangePlan:
        raise Unavailable()
    _checkpoint(plan.previous)
    if (plan.role not in ROLES or plan.action not in ("rotate","revoke")
            or type(plan.planned_at) is not int or not 0<plan.planned_at<=MAX_TIME-TTL
            or (plan.action=="rotate" and not _hex(plan.replacement_fingerprint))
            or (plan.action=="revoke" and plan.replacement_fingerprint is not None)):
        raise Unavailable()
    return asdict(plan)


def _digest(plan):
    return hashlib.sha256(DOMAIN+b"/plan/"+_canonical(_plan_body(plan))).hexdigest()


def _approval_body(approval):
    if (type(approval) is not ChangeApproval or approval.authority not in AUTHORITIES
            or not _hex(approval.plan_digest) or type(approval.issued) is not int
            or not 0<approval.issued<=MAX_TIME-TTL):
        raise Unavailable()
    return {"authority":approval.authority,"plan_digest":approval.plan_digest,"issued":approval.issued}


def approve_change(authority,key,plan,issued):
    approval=ChangeApproval(authority,_digest(plan),issued,"")
    return ChangeApproval(authority,approval.plan_digest,issued,_mac(key,b"approval",_approval_body(approval)))


class AdminCredentialRegistry:
    def __init__(self,root,registry_key,authority_keys,anchor):
        self.root=_private_directory(root)
        _key(registry_key)
        if (type(anchor) is not FileAnchor or anchor.root.resolve()==self.root.resolve()
                or type(authority_keys) is not dict or set(authority_keys)!=set(AUTHORITIES)):
            raise Unavailable()
        for k in authority_keys.values():
            _key(k)
        if len({registry_key,*authority_keys.values()})!=3:
            raise Unavailable()
        self._key=registry_key
        self._authorities=dict(authority_keys)
        self._anchor=anchor
        self._mutex=FileAnchor(self.root)

    def __repr__(self):
        return "<AdminCredentialRegistry redacted>"

    def _protected(self):
        return {fingerprint(k) for k in (self._key,*self._authorities.values())}

    def assert_separate(self,*keys):
        if any(fingerprint(k) in self._protected() for k in keys):
            raise Unavailable()

    def _read(self,path):
        if path.lstat().st_nlink!=1:
            raise Unavailable()
        return json.loads(_read_bounded(path,8192).decode("ascii"),object_pairs_hook=_unique)

    def _path(self,n):
        return self.root/f"event-{n:04d}.json"

    def initialize(self,instance,keys,now):
        try:
            if (not _hex(instance,32) or type(keys) is not dict or set(keys)!=set(ROLES)
                    or type(now) is not int or not 0<now<=MAX_TIME-TTL):
                raise Unavailable()
            fps={r:fingerprint(keys[r]) for r in ROLES}
            if len(set(fps.values()))!=len(ROLES) or set(fps.values())&self._protected():
                raise Unavailable()
            body={"instance":instance,"created":now,"fingerprints":fps,
                  "authorities":{r:fingerprint(self._authorities[r]) for r in AUTHORITIES},
                  "roots":[str(self.root.resolve()),str(self._anchor.root.resolve())]}
            anchor=Checkpoint(instance,0,_mac(self._key,b"genesis",body))
            with self._mutex._locked():
                if {p.name for p in self.root.iterdir()}!={"anchor.lock"}:
                    raise Unavailable()
                _write_exclusive(self.root/"genesis.json",_canonical(body))
                _sync_directory(self.root)
                self._anchor.initialize(anchor)
                self._verify(instance)
            return anchor
        except Exception:
            raise Unavailable() from None

    def _transition(self,body,roles,seen,last,previous):
        if (type(body) is not dict or set(body)!={"instance","seq","previous","role","action","replacement","at","plan"}
                or body["instance"]!=previous.instance or type(body["seq"]) is not int
                or body["seq"]!=previous.count+1 or body["previous"]!=previous.head
                or body["role"] not in ROLES or body["action"] not in ("rotate","revoke")
                or type(body["at"]) is not int or not last<body["at"]<=MAX_TIME
                or not _hex(body["plan"])):
            raise Unavailable()
        current=roles[body["role"]]
        fp=body["replacement"]
        if body["action"]=="revoke":
            if current["state"]!="active" or fp is not None:
                raise Unavailable()
            current["state"]="revoked"
        else:
            if not _hex(fp) or fp in seen or fp in self._protected():
                raise Unavailable()
            roles[body["role"]]={"version":current["version"]+1,"fingerprint":fp,"state":"active"}
            seen.add(fp)
        return body["at"]

    def _verify(self,instance):
        try:
            anchor=self._anchor.load()
            if anchor.instance!=instance or anchor.count>LIMIT:
                raise Unavailable()
            names={p.name for p in self.root.iterdir()}
            if names!={"anchor.lock","genesis.json",*(self._path(n).name for n in range(1,anchor.count+1))}:
                raise Unavailable()
            genesis=self._read(self.root/"genesis.json")
            if (type(genesis) is not dict or set(genesis)!={"instance","created","fingerprints","authorities","roots"}
                    or genesis["authorities"]!={r:fingerprint(self._authorities[r]) for r in AUTHORITIES}
                    or genesis["roots"]!=[str(self.root.resolve()),str(self._anchor.root.resolve())]
                    or genesis["instance"]!=instance or type(genesis["created"]) is not int
                    or not 0<genesis["created"]<=MAX_TIME-TTL or type(genesis["fingerprints"]) is not dict
                    or set(genesis["fingerprints"])!=set(ROLES)
                    or not all(_hex(fp) for fp in genesis["fingerprints"].values())):
                raise Unavailable()
            seen=set(genesis["fingerprints"].values())
            if len(seen)!=len(ROLES) or seen&self._protected():
                raise Unavailable()
            roles={r:{"version":1,"fingerprint":genesis["fingerprints"][r],"state":"active"} for r in ROLES}
            current=Checkpoint(instance,0,_mac(self._key,b"genesis",genesis))
            last=genesis["created"]
            for n in range(1,anchor.count+1):
                body=self._read(self._path(n))
                last=self._transition(body,roles,seen,last,current)
                current=Checkpoint(instance,n,_mac(self._key,b"event",body))
            if current!=anchor:
                raise Unavailable()
            return anchor,roles,seen,last
        except Exception:
            raise Unavailable() from None

    def inspect(self,instance):
        with self._mutex._locked():
            anchor,roles,_,_=self._verify(instance)
            return {"checkpoint":anchor,"roles":{r:{"version":v["version"],"state":v["state"]} for r,v in roles.items()},
                    "ready":all(v["state"]=="active" for v in roles.values())}

    def plan(self,instance,role,action,now,*,replacement_key=None):
        with self._mutex._locked():
            anchor,roles,seen,last=self._verify(instance)
            fp=fingerprint(replacement_key) if replacement_key is not None else None
            plan=ChangePlan(anchor,role,action,fp,now)
            _plan_body(plan)
            if now<=last or anchor.count>=LIMIT:
                raise Unavailable()
            self._transition(self._event(plan,now),roles,seen,last,anchor)
            return plan

    def _event(self,plan,now):
        return {"instance":plan.previous.instance,"seq":plan.previous.count+1,"previous":plan.previous.head,
                "role":plan.role,"action":plan.action,"replacement":plan.replacement_fingerprint,
                "at":now,"plan":_digest(plan)}

    def apply(self,plan,approvals,now,*,replacement_key=None):
        try:
            _plan_body(plan)
            if (type(now) is not int or not plan.planned_at<=now<plan.planned_at+TTL
                    or type(approvals) is not tuple or len(approvals)!=len(AUTHORITIES)):
                raise Unavailable()
            fp=fingerprint(replacement_key) if replacement_key is not None else None
            if fp!=plan.replacement_fingerprint:
                raise Unavailable()
            authorities=set()
            for approval in approvals:
                body=_approval_body(approval)
                if (approval.authority in authorities or approval.plan_digest!=_digest(plan)
                        or not plan.planned_at<=approval.issued<=now<approval.issued+TTL
                        or not _hex(approval.tag)
                        or not hmac.compare_digest(approval.tag,_mac(self._authorities[approval.authority],b"approval",body))):
                    raise Unavailable()
                authorities.add(approval.authority)
            with self._mutex._locked():
                anchor,roles,seen,last=self._verify(plan.previous.instance)
                if anchor!=plan.previous or anchor.count>=LIMIT:
                    raise Unavailable()
                body=self._event(plan,now)
                self._transition(body,roles,seen,last,anchor)
                current=Checkpoint(anchor.instance,anchor.count+1,_mac(self._key,b"event",body))
                _write_exclusive(self._path(current.count),_canonical(body))
                _sync_directory(self.root)
                self._anchor.compare_and_set(anchor,current)
                if self._verify(anchor.instance)[0]!=current:
                    raise Unavailable()
            return current
        except Exception:
            raise Unavailable() from None

    @contextmanager
    def guard(self,expected,keys):
        """Validate current active keys and hold the lifecycle lock through use."""
        _checkpoint(expected)
        with self._mutex._locked():
            anchor,roles,_,_=self._verify(expected.instance)
            if (anchor!=expected or type(keys) is not dict or set(keys)!=set(ROLES)
                    or any(v["state"]!="active" or not hmac.compare_digest(v["fingerprint"],fingerprint(keys[r]))
                           for r,v in roles.items())):
                raise Unavailable()
            yield
