"""IND34-C3-B7: forward-only administrative checkpoint reconciliation.

Only a witnessed single committed event ahead of the anchor can be repaired.
No rollback, ledger edits, recovery key release or approval reinstatement.
"""
from contextlib import closing
from dataclasses import asdict,dataclass,field,replace
import hashlib
import hmac
import json
import os
from pathlib import Path
import sqlite3
import stat

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_custody_ledger import PersistentRecoveryGate,_checkpoint,_hex,_key,MAX_TIME
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B7/admin-repair/v1"
ROLES=("recovery-admin","security-admin")
TTL=120


@dataclass(frozen=True)
class Witness:
    previous:Checkpoint
    current:Checkpoint
    tag:str=field(repr=False)


@dataclass(frozen=True)
class RepairPlan:
    previous:Checkpoint
    current:Checkpoint
    witness_tag:str=field(repr=False)
    digest:str


@dataclass(frozen=True)
class AdminApproval:
    role:str
    plan_digest:str
    issued:int
    expires:int
    tag:str=field(repr=False)
    credential_checkpoint:Checkpoint|None=None


def _canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")


def _mac(key,kind,data):
    _key(key)
    return hmac.new(key,DOMAIN+b"/"+kind+b"\0"+_canonical(data),hashlib.sha256).hexdigest()


def _pair(previous,current):
    _checkpoint(previous)
    _checkpoint(current)
    if previous.instance!=current.instance or current.count!=previous.count+1 or previous.head==current.head:
        raise Unavailable()
    return {"previous":asdict(previous),"current":asdict(current)}


class WitnessStore:
    """Separate private witness directory and independent HMAC key (synthetic)."""
    def __init__(self,root,key):
        _key(key)
        self.root=_private_directory(root)
        self._key=key

    def __repr__(self):
        return "<WitnessStore redacted>"

    def assert_separate(self,*keys):
        for k in keys:
            _key(k)
        if any(hmac.compare_digest(self._key,k) for k in keys):
            raise Unavailable()

    def _path(self,current):
        _checkpoint(current)
        return self.root/f"witness-{current.instance}-{current.count}.json"

    def record(self,previous,current):
        body=_pair(previous,current)
        tag=_mac(self._key,b"witness",body)
        data=_canonical({**body,"tag":tag})
        try:
            # An identical retry is harmless; a different witness for the same
            # sequence is refused even if the transaction never committed.
            path=self._path(current)
            try:
                _write_exclusive(path,data)
                _sync_directory(self.root)
            except FileExistsError:
                if _read_bounded(path,4096)!=data:
                    raise Unavailable()
            if self.read(current)!=Witness(previous,current,tag):
                raise Unavailable()
        except Exception:
            raise Unavailable() from None

    def read(self,current):
        def unique(pairs):
            d={}
            for k,v in pairs:
                if k in d:
                    raise Unavailable()
                d[k]=v
            return d
        try:
            d=json.loads(_read_bounded(self._path(current),4096).decode("ascii"),object_pairs_hook=unique)
            if type(d) is not dict or set(d)!={"previous","current","tag"}:
                raise Unavailable()
            w=Witness(Checkpoint(**d["previous"]),Checkpoint(**d["current"]),d["tag"])
            body=_pair(w.previous,w.current)
            if w.current!=current or not _hex(w.tag) or not hmac.compare_digest(_mac(self._key,b"witness",body),w.tag):
                raise Unavailable()
            return w
        except Exception:
            raise Unavailable() from None


def _plan(previous,current,witness_tag):
    body=_pair(previous,current)
    if not _hex(witness_tag):
        raise Unavailable()
    digest=hashlib.sha256(DOMAIN+b"/plan/"+_canonical({**body,"witness_tag":witness_tag})).hexdigest()
    return RepairPlan(previous,current,witness_tag,digest)


def _inspect_locked(db,gate,witness):
    previous=gate._anchor.load()
    _checkpoint(previous)
    # The final event is only a proposed checkpoint; the entire chain is
    # independently authenticated before accepting it.
    row=db.execute("SELECT seq,tag FROM consumed ORDER BY seq DESC LIMIT 1").fetchone()
    if row is None or row[0]!=previous.count+1 or not _hex(row[1]):
        raise Unavailable()
    current=Checkpoint(previous.instance,row[0],row[1])
    gate._verify(db,current)
    if previous.count==0:
        prefix=gate._genesis(db,previous.instance)
    else:
        prefix_row=db.execute("SELECT tag FROM consumed WHERE seq=?",(previous.count,)).fetchone()
        if prefix_row is None:
            raise Unavailable()
        prefix=prefix_row[0]
    if not hmac.compare_digest(prefix,previous.head):
        raise Unavailable()
    w=witness.read(current)
    if w.previous!=previous:
        raise Unavailable()
    return _plan(previous,current,w.tag)


def _connect(gate,write=False):
    info=gate.path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid()
            or stat.S_IMODE(info.st_mode)&0o077):
        raise Unavailable()
    db=sqlite3.connect(gate.path.resolve(strict=True).as_uri()+("?mode=rw" if write else "?mode=ro"),uri=True,timeout=3)
    db.execute("PRAGMA trusted_schema=OFF")
    if not write:
        db.execute("PRAGMA query_only=ON")
    return db


def inspect_repair(gate,witness):
    """Read-only assessment. All other divergence types stay blocked."""
    try:
        if type(gate) is not PersistentRecoveryGate or type(witness) is not WitnessStore:
            raise Unavailable()
        witness.assert_separate(gate._key)
        with closing(_connect(gate)) as db:
            db.execute("BEGIN")
            return _inspect_locked(db,gate,witness)
    except Exception:
        raise Unavailable() from None


def _approval_body(a):
    if (type(a) is not AdminApproval or type(a.role) is not str or a.role not in ROLES
            or not _hex(a.plan_digest) or type(a.issued) is not int or type(a.expires) is not int
            or not 0<a.issued<a.expires<=MAX_TIME or a.expires-a.issued>TTL):
        raise Unavailable()
    body={"role":a.role,"plan_digest":a.plan_digest,"issued":a.issued,"expires":a.expires}
    if a.credential_checkpoint is not None:
        _checkpoint(a.credential_checkpoint)
        body["credential_checkpoint"]=asdict(a.credential_checkpoint)
    return body


def approve_repair(role,key,plan,now,*,credential_checkpoint=None):
    """Synthetic administrative signer; no claim of actual human authentication."""
    if type(plan) is not RepairPlan or _plan(plan.previous,plan.current,plan.witness_tag)!=plan or type(now) is not int:
        raise Unavailable()
    if credential_checkpoint is not None:
        _checkpoint(credential_checkpoint)
        if credential_checkpoint.instance!=plan.current.instance:
            raise Unavailable()
    a=AdminApproval(role,plan.digest,now,now+TTL,"",credential_checkpoint)
    return replace(a,tag=_mac(key,b"admin-approval",_approval_body(a)))


def apply_repair(gate,witness,plan,approvals,admin_keys,now):
    """Serialize audited repair with a configured emergency stop."""
    try:
        if type(gate) is not PersistentRecoveryGate:
            raise Unavailable()
        with gate._operation_guard():
            return _apply_repair(gate,witness,plan,approvals,admin_keys,now)
    except Exception:
        raise Unavailable() from None


def _apply_repair(gate,witness,plan,approvals,admin_keys,now):
    """Revalidate under SQLite writer lock; advance only external checkpoint.

    Does not invoke resolve_recovery and never returns key material.
    """
    try:
        if (type(gate) is not PersistentRecoveryGate or type(witness) is not WitnessStore
                or type(plan) is not RepairPlan or _plan(plan.previous,plan.current,plan.witness_tag)!=plan
                or type(approvals) is not tuple or len(approvals)!=2
                or type(admin_keys) is not dict or set(admin_keys)!=set(ROLES)
                or type(now) is not int or not 0<now<=MAX_TIME):
            raise Unavailable()
        for k in admin_keys.values():
            _key(k)
        if len({gate._key,*admin_keys.values()})!=3:
            raise Unavailable()
        if gate._admin_keys is not None and any(
                not hmac.compare_digest(admin_keys[r],gate._admin_keys[r]) for r in ROLES):
            raise Unavailable()
        witness.assert_separate(gate._key,*admin_keys.values())
        audit=gate._admin_audit
        if audit is not None:
            if (gate._witness is None or gate._witness.root.resolve()!=witness.root.resolve()
                    or not hmac.compare_digest(gate._witness._key,witness._key)):
                raise Unavailable()
            gate._witness.assert_separate(gate._key,*admin_keys.values())
            audit.assert_separate(gate._key,witness._key,*admin_keys.values())
        roles=set()
        for a in approvals:
            body=_approval_body(a)
            if (a.role in roles or a.plan_digest!=plan.digest or a.credential_checkpoint!=gate._credential_checkpoint
                    or not _hex(a.tag) or not a.issued<=now<a.expires
                    or not hmac.compare_digest(_mac(admin_keys[a.role],b"admin-approval",body),a.tag)):
                raise Unavailable()
            roles.add(a.role)
        with closing(_connect(gate,write=True)) as db:
            with db:
                db.execute("BEGIN IMMEDIATE")
                if _inspect_locked(db,gate,witness)!=plan:
                    raise Unavailable()
                event_at=db.execute("SELECT at FROM consumed WHERE seq=?",(plan.current.count,)).fetchone()[0]
                if now<event_at or any(a.issued<event_at for a in approvals):
                    raise Unavailable()
                # Persist the authenticated intent before any checkpoint advance.
                if audit is not None:
                    audit.begin(plan,now)
                # No ledger write; the consumed event remains consumed.
                gate._anchor.compare_and_set(plan.previous,plan.current)
                if gate._anchor.load()!=plan.current:
                    raise Unavailable()
                if audit is not None:
                    audit.complete(plan,now)
        return {"anchor_advanced":True,"manual_review_required":True,"keys_released":False,
                "automatic_replay":False,"approval_reactivation":False,"production":False}
    except Exception:
        raise Unavailable() from None
