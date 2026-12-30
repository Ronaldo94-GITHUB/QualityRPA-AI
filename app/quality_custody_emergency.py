"""B12: one-way, authenticated emergency stop for the custody service.

A separate emergency authority may disable recovery, not authorize recovery.
The stop persists across process restart. No unfreeze API exists.
"""
from contextlib import contextmanager
from dataclasses import dataclass,field
import hashlib
import hmac
import json

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor,_checkpoint,_key,_hex,MAX_TIME
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B12/emergency-stop/v1"
REASONS=frozenset({"credential-compromise","audit-incident","custody-incident"})
TTL=120


def _mac(key,value):
    _key(key)
    return hmac.new(key,DOMAIN+b"\0"+json.dumps(value,sort_keys=True,separators=(",",":")).encode("ascii"),
                    hashlib.sha256).hexdigest()


@dataclass(frozen=True)
class FreezeRequest:
    instance:str
    reason:str
    issued:int
    tag:str=field(repr=False)


def _body(request):
    if (type(request) is not FreezeRequest or not _hex(request.instance,32)
            or type(request.reason) is not str or request.reason not in REASONS
            or type(request.issued) is not int or not 0<request.issued<=MAX_TIME-TTL):
        raise Unavailable()
    return {"instance":request.instance,"reason":request.reason,"issued":request.issued}


def authorize_freeze(instance,reason,issued,key):
    request=FreezeRequest(instance,reason,issued,"")
    return FreezeRequest(instance,reason,issued,_mac(key,["authorize",_body(request)]))


class EmergencyStop:
    def __init__(self,root,status_key,authority_key,anchor):
        self.root=_private_directory(root)
        _key(status_key)
        _key(authority_key)
        if (type(anchor) is not FileAnchor or self.root.resolve()==anchor.root.resolve()
                or hmac.compare_digest(status_key,authority_key)):
            raise Unavailable()
        self._key=status_key
        self._authority=authority_key
        self._anchor=anchor
        self._mutex=FileAnchor(self.root)

    def __repr__(self):
        return "<EmergencyStop redacted>"

    def assert_separate(self,*keys):
        for k in keys:
            _key(k)
            if hmac.compare_digest(k,self._key) or hmac.compare_digest(k,self._authority):
                raise Unavailable()

    def initialize(self,checkpoint):
        _checkpoint(checkpoint)
        if checkpoint.count!=0:
            raise Unavailable()
        try:
            with self._mutex._locked():
                if {p.name for p in self.root.iterdir()}!={"anchor.lock"}:
                    raise Unavailable()
                self._anchor.initialize(Checkpoint(checkpoint.instance,0,_mac(self._key,["active",checkpoint.instance])))
        except Exception:
            raise Unavailable() from None

    def _status(self,instance):
        try:
            anchor=self._anchor.load()
            if anchor.instance!=instance or anchor.count not in (0,1):
                raise Unavailable()
            names={p.name for p in self.root.iterdir()}
            if anchor.count==0:
                if names!={"anchor.lock"} or not hmac.compare_digest(anchor.head,_mac(self._key,["active",instance])):
                    raise Unavailable()
                return anchor,False
            if names!={"anchor.lock","frozen.json"}:
                raise Unavailable()
            path=self.root/"frozen.json"
            if path.lstat().st_nlink!=1:
                raise Unavailable()
            def unique(pairs):
                result={}
                for k,v in pairs:
                    if k in result:
                        raise Unavailable()
                    result[k]=v
                return result
            body=json.loads(_read_bounded(path,4096).decode("ascii"),object_pairs_hook=unique)
            if (type(body) is not dict or set(body)!={"instance","reason","issued","at","authorization_digest"}
                    or body["instance"]!=instance or type(body["reason"]) is not str or body["reason"] not in REASONS
                    or type(body["issued"]) is not int or type(body["at"]) is not int
                    or not 0<body["issued"]<=body["at"]<body["issued"]+TTL<=MAX_TIME
                    or not _hex(body["authorization_digest"])
                    or not hmac.compare_digest(anchor.head,_mac(self._key,["frozen",body]))):
                raise Unavailable()
            return anchor,True
        except Exception:
            raise Unavailable() from None

    def inspect(self,instance):
        with self._mutex._locked():
            _,frozen=self._status(instance)
            return {"frozen":frozen,"recovery_allowed":not frozen,"automatic_unfreeze":False}

    @contextmanager
    def guard(self,instance):
        """Serialize release/repair against emergency activation."""
        with self._mutex._locked():
            _,frozen=self._status(instance)
            if frozen:
                raise Unavailable()
            yield

    def freeze(self,request,now):
        """Only forward transition; a failed publication is also fail-closed."""
        try:
            body=_body(request)
            if (type(now) is not int or not request.issued<=now<request.issued+TTL
                    or not _hex(request.tag)
                    or not hmac.compare_digest(request.tag,_mac(self._authority,["authorize",body]))):
                raise Unavailable()
            with self._mutex._locked():
                previous,frozen=self._status(request.instance)
                if frozen:
                    raise Unavailable()
                body.update(at=now,authorization_digest=hashlib.sha256(bytes.fromhex(request.tag)).hexdigest())
                tag=_mac(self._key,["frozen",body])
                _write_exclusive(self.root/"frozen.json",json.dumps(body,sort_keys=True,separators=(",",":")).encode("ascii"))
                _sync_directory(self.root)
                self._anchor.compare_and_set(previous,Checkpoint(request.instance,1,tag))
                if not self._status(request.instance)[1]:
                    raise Unavailable()
            return {"frozen":True,"recovery_allowed":False,"automatic_unfreeze":False}
        except Exception:
            raise Unavailable() from None
