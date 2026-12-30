"""IND34-C3-A: independently anchored retention audit recovery, read-only.

No identities are reactivated, no tokens or backup payloads exported, and no
disposal or release capability is returned. The caller retains checkpoints
and a separate evidence HMAC key outside the recovered database.
"""
from dataclasses import asdict, dataclass, field
from contextlib import closing
import hashlib
import hmac
import json
from pathlib import Path
import re
import sqlite3

from app.audit_integrity import Checkpoint, MAX_EVENTS
from app.identity import APP_ID, Unavailable
from app.identity_audit_chain import _sign
from app.quality_retention_review import RetentionReviewStore, DOMAIN as AUDIT_DOMAIN

DOMAIN=b"QualityRPA/IND34-C3-A/retention-recovery/v1"
LIMIT=1000
MAX_JSON=1024*1024
TENANTS=("DEMO-A","DEMO-B")


@dataclass(frozen=True)
class ReviewEvidence:
    tenant:str
    intent:str
    digest:str=field(repr=False)
    request_seq:int
    state:str
    decision_seq:int|None


@dataclass(frozen=True)
class Snapshot:
    checkpoint:Checkpoint
    prior:Checkpoint|None
    reviews:tuple[ReviewEvidence,...]


@dataclass(frozen=True)
class Evidence:
    cutoff:Snapshot
    latest:Snapshot
    tag:str=field(repr=False)


def _hex(v,n):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None


def _key(k):
    if type(k) is not bytes or len(k)!=32:
        raise Unavailable()


def _checkpoint(c):
    if (type(c) is not Checkpoint or not _hex(c.instance,32) or not _hex(c.head,64)
            or type(c.count) is not int or not 0<=c.count<=MAX_EVENTS):
        raise Unavailable()


def capture(path,audit_key,expected,*,prior=None):
    """Read-only verification of the review audit, not of identities or sessions."""
    _key(audit_key)
    _checkpoint(expected)
    if prior is not None:
        _checkpoint(prior)
        if prior.instance!=expected.instance or prior.count>=expected.count:
            raise Unavailable()
    try:
        location=Path(path).resolve(strict=True)
        with closing(sqlite3.connect(location.as_uri()+"?mode=ro",uri=True,timeout=3)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            db.execute("BEGIN")
            if (db.execute("PRAGMA application_id").fetchone()[0]!=APP_ID
                    or db.execute("PRAGMA user_version").fetchone()[0]!=RetentionReviewStore.schema_version
                    or {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}!=RetentionReviewStore.tables
                    or [tuple(r) for r in db.execute("SELECT id,instance FROM audit_chain_meta LIMIT 2")]!=[(1,expected.instance)]
                    or db.execute("SELECT count(*) FROM identity_audit").fetchone()[0]!=expected.count
                    or db.execute("SELECT count(*) FROM audit_chain_tags").fetchone()[0]!=expected.count):
                raise Unavailable()
            head=_sign(audit_key,b"genesis",[expected.instance],domain=AUDIT_DOMAIN)
            prefix_checked=prior is None or (prior.count==0 and hmac.compare_digest(prior.head,head))
            count=0
            for row in db.execute("""SELECT a.id,a.at,a.tenant,a.username,a.event,t.previous,t.tag
                FROM identity_audit a LEFT JOIN audit_chain_tags t ON t.id=a.id ORDER BY a.id"""):
                seq,at,tenant,user,event,prev,tag=tuple(row)
                count+=1
                if count>MAX_EVENTS or seq!=count or prev!=head or not _hex(tag,64):
                    raise Unavailable()
                RetentionReviewStore._validate_audit_event(tenant,user,event,at)
                mac=_sign(audit_key,b"event",[expected.instance,seq,at,tenant,user,event,prev],domain=AUDIT_DOMAIN)
                if not hmac.compare_digest(mac,tag):
                    raise Unavailable()
                head=tag
                if prior is not None and seq==prior.count:
                    prefix_checked=hmac.compare_digest(head,prior.head)
            if not prefix_checked or count!=expected.count or not hmac.compare_digest(head,expected.head):
                raise Unavailable()
            items=RetentionReviewStore._retention_intents(db)
            decisions={}
            for seq,tenant,event in db.execute("SELECT id,tenant,event FROM identity_audit WHERE event LIKE 'q34r:decision:%'"):
                k=(tenant,event.split(":")[2])
                if k in decisions:
                    raise Unavailable()
                decisions[k]=seq
            reviews=tuple(ReviewEvidence(t,i,v["digest"],v["sequence"],v["state"],decisions.get((t,i)))
                          for (t,i),v in sorted(items.items()))
            result=Snapshot(expected,prior,reviews)
            _snapshot(result)
            return result
    except Exception:
        raise Unavailable() from None


def _snapshot(s):
    if type(s) is not Snapshot or type(s.reviews) is not tuple or len(s.reviews)>LIMIT:
        raise Unavailable()
    _checkpoint(s.checkpoint)
    if s.prior is not None:
        _checkpoint(s.prior)
        if s.prior.instance!=s.checkpoint.instance or s.prior.count>=s.checkpoint.count:
            raise Unavailable()
    out={}
    sequences=set()
    for r in s.reviews:
        if (type(r) is not ReviewEvidence or type(r.tenant) is not str or r.tenant not in TENANTS
                or not _hex(r.intent,32) or not _hex(r.digest,64)
                or type(r.request_seq) is not int or not 1<=r.request_seq<=s.checkpoint.count
                or type(r.state) is not str or r.state not in ("pending","accepted","rejected")
                or (r.state=="pending" and r.decision_seq is not None)
                or (r.state!="pending" and (type(r.decision_seq) is not int
                                            or not r.request_seq<r.decision_seq<=s.checkpoint.count))):
            raise Unavailable()
        k=(r.tenant,r.intent)
        event_seqs={r.request_seq} if r.decision_seq is None else {r.request_seq,r.decision_seq}
        if k in out or sequences.intersection(event_seqs):
            raise Unavailable()
        sequences.update(event_seqs)
        out[k]=r
    if list(out)!=sorted(out):
        raise Unavailable()
    return out


def _bound(cutoff,latest):
    old,new=_snapshot(cutoff),_snapshot(latest)
    if (cutoff.prior is not None or latest.prior!=cutoff.checkpoint
            or cutoff.checkpoint.head==latest.checkpoint.head or not set(old)<=set(new)):
        raise Unavailable()
    for k,r in new.items():
        prev=old.get(k)
        if prev is None:
            if r.request_seq<=cutoff.checkpoint.count:
                raise Unavailable()
        elif (r.digest!=prev.digest or r.request_seq!=prev.request_seq
              or (prev.state!="pending" and r!=prev)
              or (prev.state=="pending" and r.state!="pending" and r.decision_seq<=cutoff.checkpoint.count)):
            raise Unavailable()
    return old,new


def seal(cutoff,latest,key):
    _key(key)
    _bound(cutoff,latest)
    raw=json.dumps({"cutoff":asdict(cutoff),"latest":asdict(latest)},sort_keys=True,separators=(",",":")).encode("ascii")
    return Evidence(cutoff,latest,hmac.new(key,DOMAIN+b"\0"+raw,hashlib.sha256).hexdigest())


def encode(evidence):
    if type(evidence) is not Evidence or not _hex(evidence.tag,64):
        raise Unavailable()
    _bound(evidence.cutoff,evidence.latest)
    raw=json.dumps(asdict(evidence),sort_keys=True,separators=(",",":"))
    if len(raw)>MAX_JSON:
        raise Unavailable()
    return raw


def decode(raw):
    """Parse bounded evidence; parsing alone does not establish authenticity."""
    if type(raw) is not str or not 1<=len(raw)<=MAX_JSON or not raw.isascii():
        raise Unavailable()
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:
                raise Unavailable()
            result[k]=v
        return result
    try:
        data=json.loads(raw,object_pairs_hook=unique)
        def snapshot(d):
            if type(d) is not dict or set(d)!={"checkpoint","prior","reviews"} or type(d["reviews"]) is not list:
                raise Unavailable()
            return Snapshot(Checkpoint(**d["checkpoint"]),None if d["prior"] is None else Checkpoint(**d["prior"]),
                            tuple(ReviewEvidence(**r) for r in d["reviews"]))
        if type(data) is not dict or set(data)!={"cutoff","latest","tag"}:
            raise Unavailable()
        result=Evidence(snapshot(data["cutoff"]),snapshot(data["latest"]),data["tag"])
        if not _hex(result.tag,64):
            raise Unavailable()
        _bound(result.cutoff,result.latest)
        return result
    except Exception:
        raise Unavailable() from None


def reconcile(path,audit_key,evidence_key,evidence,expected_tag):
    """Verify exact cutoff; classify omissions without replay or reinstatement."""
    _key(audit_key)
    _key(evidence_key)
    if hmac.compare_digest(audit_key,evidence_key) or type(evidence) is not Evidence or not _hex(expected_tag,64) or not _hex(evidence.tag,64):
        raise Unavailable()
    actual=seal(evidence.cutoff,evidence.latest,evidence_key)
    if not hmac.compare_digest(actual.tag,evidence.tag) or not hmac.compare_digest(evidence.tag,expected_tag):
        raise Unavailable()
    restored=capture(path,audit_key,evidence.cutoff.checkpoint)
    if restored!=evidence.cutoff:
        raise Unavailable()
    old,new=_bound(restored,evidence.latest)
    results=[]
    for k,r in new.items():
        if k not in old:
            state="request_after_cutoff_missing"
        elif r.state!=old[k].state:
            state="decision_after_cutoff_missing"
        else:
            state="historical_evidence_preserved"
        results.append((*k,state))
    return {"rows":tuple(results),"manual_review_required":True,"automatic_replay":False,
            "approval_reactivation":False,"session_reactivation":False,"disposal_authorized":False,
            "production":False}
