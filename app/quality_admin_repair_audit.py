"""B9: independently keyed, checkpoint-anchored administrative repair audit.

An incomplete or inconsistent journal blocks new repair and key releases in
explicit audited mode. Local files are not an independently administered vault.
"""
import hashlib
import hmac
import json

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor,_checkpoint,_hex,_key,MAX_EVENTS,MAX_TIME
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B9/admin-audit/v1"


def _canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def _mac(key,value):
    return hmac.new(key,DOMAIN+b"\0"+_canonical(value),hashlib.sha256).hexdigest()


def _unique(pairs):
    result={}
    for k,v in pairs:
        if k in result:
            raise Unavailable()
        result[k]=v
    return result


class AdminRepairAudit:
    def __init__(self,root,key,anchor):
        self.root=_private_directory(root)
        _key(key)
        if type(anchor) is not FileAnchor or self.root.resolve()==anchor.root.resolve():
            raise Unavailable()
        self._key=key
        self._anchor=anchor

    def __repr__(self):
        return "<AdminRepairAudit redacted>"

    def assert_separate(self,*keys):
        for k in keys:
            _key(k)
            if hmac.compare_digest(self._key,k):
                raise Unavailable()

    def initialize(self,ledger_checkpoint):
        _checkpoint(ledger_checkpoint)
        if ledger_checkpoint.count!=0 or any(self.root.iterdir()):
            raise Unavailable()
        genesis=Checkpoint(ledger_checkpoint.instance,0,_mac(self._key,["genesis",ledger_checkpoint.instance]))
        self._anchor.initialize(genesis)
        return genesis

    def _path(self,seq):
        return self.root/f"event-{seq:06d}.json"

    def _transition(self,body,pending,last,seq,instance,head):
        if (type(body) is not dict or set(body)!={"seq","instance","phase","plan","target_count","at","previous"}
                or type(body["seq"]) is not int or body["seq"]!=seq or body["instance"]!=instance
                or body["previous"]!=head or not _hex(body["plan"])
                or type(body["target_count"]) is not int or not 1<=body["target_count"]<=MAX_EVENTS
                or type(body["at"]) is not int or not 0<body["at"]<=MAX_TIME
                or body["at"]<last[1]):
            raise Unavailable()
        if body["phase"]=="intent" and pending is None and body["target_count"]>last[0]:
            return body,last
        if (body["phase"]=="completed" and pending is not None
                and all(body[k]==pending[k] for k in ("plan","target_count"))
                and body["at"]>=pending["at"]):
            return None,(body["target_count"],body["at"])
        raise Unavailable()

    def _verify(self,instance):
        try:
            anchor=self._anchor.load()
            if anchor.instance!=instance:
                raise Unavailable()
            names={p.name for p in self.root.iterdir()}
            if names!={self._path(n).name for n in range(1,anchor.count+1)}:
                raise Unavailable()
            head=_mac(self._key,["genesis",instance])
            pending=None
            last=(0,0)
            for seq in range(1,anchor.count+1):
                path=self._path(seq)
                if path.lstat().st_nlink!=1:
                    raise Unavailable()
                row=json.loads(_read_bounded(path,4096).decode("ascii"),object_pairs_hook=_unique)
                if type(row) is not dict or set(row)!={"body","tag"} or not _hex(row["tag"]):
                    raise Unavailable()
                body=row["body"]
                pending,last=self._transition(body,pending,last,seq,instance,head)
                if not hmac.compare_digest(_mac(self._key,body),row["tag"]):
                    raise Unavailable()
                head=row["tag"]
            if not hmac.compare_digest(head,anchor.head):
                raise Unavailable()
            return anchor,pending,last
        except Exception:
            raise Unavailable() from None

    def inspect(self,instance):
        anchor,pending,last=self._verify(instance)
        return {"events":anchor.count,"pending":pending is not None,"last_completed_count":last[0]}

    def assert_ready(self,checkpoint):
        _checkpoint(checkpoint)
        _,pending,last=self._verify(checkpoint.instance)
        if pending is not None or last[0]>checkpoint.count:
            raise Unavailable()

    def _append(self,plan,phase,now):
        anchor,pending,last=self._verify(plan.current.instance)
        seq=anchor.count+1
        if seq>MAX_EVENTS:
            raise Unavailable()
        body={"seq":seq,"instance":anchor.instance,"phase":phase,"plan":plan.digest,
              "target_count":plan.current.count,"at":now,"previous":anchor.head}
        self._transition(body,pending,last,seq,anchor.instance,anchor.head)
        tag=_mac(self._key,body)
        new=Checkpoint(anchor.instance,seq,tag)
        try:
            _write_exclusive(self._path(seq),_canonical({"body":body,"tag":tag}))
            _sync_directory(self.root)
            self._anchor.compare_and_set(anchor,new)
            if self._verify(anchor.instance)[0]!=new:
                raise Unavailable()
        except Exception:
            raise Unavailable() from None

    def begin(self,plan,now):
        self.assert_ready(plan.previous)
        self._append(plan,"intent",now)

    def complete(self,plan,now):
        self._append(plan,"completed",now)
