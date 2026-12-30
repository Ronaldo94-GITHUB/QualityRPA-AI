"""IND34-C3-B6: durable one-use custody ledger with external checkpoint CAS.

SQLite and the external anchor cannot commit atomically. A mismatch is a
blocker, never repaired automatically. Keys are returned only after the
ledger commit and verified anchor publication.
"""
from contextlib import closing,contextmanager,ExitStack
from dataclasses import asdict
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import sqlite3
import stat
import time

from app.audit_integrity import Checkpoint
from app.identity import Unavailable
from app.quality_recovery_key_lifecycle import Approval,resolve_recovery,fingerprint
from app.recovery_drill import _private_directory,_read_bounded,_write_exclusive,_sync_directory

DOMAIN=b"QualityRPA/IND34-C3-B6/custody-ledger/v1"
APP_ID=0x51524336
SCHEMA=1
AUDITED_SCHEMA=2
EMERGENCY_SCHEMA=3
LIFECYCLE_SCHEMA=4
MAX_EVENTS=4096
MAX_TIME=9_999_999_999


def _hex(v,n=64):
    return type(v) is str and re.fullmatch(r"[a-f0-9]{"+str(n)+"}",v) is not None


def _key(k):
    if type(k) is not bytes or len(k)!=32:
        raise Unavailable()


def _checkpoint(c):
    if (type(c) is not Checkpoint or not _hex(c.instance,32) or not _hex(c.head)
            or type(c.count) is not int or not 0<=c.count<=MAX_EVENTS):
        raise Unavailable()


def _mac(key,label,fields):
    _key(key)
    raw=json.dumps(fields,separators=(",",":"),ensure_ascii=True).encode("ascii")
    return hmac.new(key,DOMAIN+b"/"+label+b"\0"+raw,hashlib.sha256).hexdigest()


def _approval_hash(tag):
    if not _hex(tag):
        raise Unavailable()
    return hashlib.sha256(DOMAIN+b"/approval/"+bytes.fromhex(tag)).hexdigest()


def _anchor_json(anchor):
    _checkpoint(anchor)
    return json.dumps(asdict(anchor),sort_keys=True,separators=(",",":")).encode("ascii")


def _parse_anchor(raw):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:
                raise Unavailable()
            d[k]=v
        return d
    try:
        d=json.loads(raw,object_pairs_hook=unique)
        if type(d) is not dict or set(d)!={"instance","count","head"}:
            raise Unavailable()
        c=Checkpoint(**d)
        _checkpoint(c)
        return c
    except Exception:
        raise Unavailable() from None


class FileAnchor:
    """Local POSIX simulation of independently retained trusted checkpoint.

    The operator must place the root in a separately controlled store in real
    use. A coordinated rollback of BOTH stores is outside this model.
    """
    def __init__(self,root):
        self.root=_private_directory(root)

    @contextmanager
    def _locked(self):
        import fcntl
        fd=os.open(self.root/"anchor.lock",os.O_CREAT|os.O_RDWR|getattr(os,"O_NOFOLLOW",0),0o600)
        try:
            info=os.fstat(fd)
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1
                    or info.st_uid!=os.geteuid() or stat.S_IMODE(info.st_mode)&0o077):
                raise Unavailable()
            deadline=time.monotonic()+3
            while True:
                try:
                    fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                    break
                except BlockingIOError:
                    if time.monotonic()>=deadline:
                        raise Unavailable()
                    time.sleep(0.02)
            yield
        finally:
            os.close(fd)

    def _load(self):
        return _parse_anchor(_read_bounded(self.root/"anchor.json",4096).decode("ascii"))

    def initialize(self,anchor):
        try:
            with self._locked():
                _write_exclusive(self.root/"anchor.json",_anchor_json(anchor))
                _sync_directory(self.root)
        except Exception:
            raise Unavailable() from None

    def load(self):
        try:
            with self._locked():
                return self._load()
        except Exception:
            raise Unavailable() from None

    def compare_and_set(self,expected,new):
        _checkpoint(expected)
        _checkpoint(new)
        if expected.instance!=new.instance or new.count!=expected.count+1:
            raise Unavailable()
        try:
            with self._locked():
                if self._load()!=expected:
                    raise Unavailable()
                temp=self.root/("anchor-"+secrets.token_hex(16)+".tmp")
                try:
                    _write_exclusive(temp,_anchor_json(new))
                    os.replace(temp,self.root/"anchor.json")
                    _sync_directory(self.root)
                finally:
                    temp.unlink(missing_ok=True)
        except Exception:
            raise Unavailable() from None


def initialize_ledger(path,key,anchor_store,*,witness=None,admin_audit=None,admin_keys=None,emergency=None,credential_registry=None,credential_created=None):
    _key(key)
    path=Path(path)
    _private_directory(path.parent)
    instance=secrets.token_hex(16)
    audited=any(x is not None for x in (witness,admin_audit,admin_keys,emergency,credential_registry))
    if credential_registry is not None:
        if type(credential_created) is not int or not 0<credential_created<=MAX_TIME-120:
            raise Unavailable()
    elif credential_created is not None:
        raise Unavailable()
    profile=None
    if audited:
        gate=PersistentRecoveryGate(path,key,anchor_store,witness=witness,admin_audit=admin_audit,admin_keys=admin_keys,emergency=emergency,credential_registry=credential_registry)
        profile=gate._profile()
        if profile is None:
            raise Unavailable()
    genesis=Checkpoint(instance,0,_mac(key,b"genesis-audited",[instance,profile]) if audited
                       else _mac(key,b"genesis",[instance]))
    try:
        _write_exclusive(path,b"")
        with closing(sqlite3.connect(path,timeout=3)) as db:
            db.execute("PRAGMA journal_mode=DELETE")
            db.execute("PRAGMA synchronous=FULL")
            with db:
                db.execute(f"PRAGMA application_id={APP_ID}")
                db.execute(f"PRAGMA user_version={LIFECYCLE_SCHEMA if credential_registry is not None else EMERGENCY_SCHEMA if emergency is not None else AUDITED_SCHEMA if audited else SCHEMA}")
                db.execute("CREATE TABLE meta(instance TEXT PRIMARY KEY, profile TEXT NOT NULL)" if audited
                           else "CREATE TABLE meta(instance TEXT PRIMARY KEY)")
                db.execute("CREATE TABLE consumed(seq INTEGER PRIMARY KEY, at INTEGER NOT NULL, registry_tag TEXT NOT NULL, binding_tag TEXT NOT NULL, approval_a TEXT NOT NULL UNIQUE, approval_b TEXT NOT NULL UNIQUE, previous TEXT NOT NULL, tag TEXT NOT NULL)")
                if audited:
                    db.execute("INSERT INTO meta VALUES(?,?)",(instance,profile))
                else:
                    db.execute("INSERT INTO meta VALUES(?)",(instance,))
        _sync_directory(path.parent)
        if audited:
            admin_audit.initialize(genesis)
        if emergency is not None:
            emergency.initialize(genesis)
        if credential_registry is not None:
            credential_registry.initialize(instance,admin_keys,credential_created)
        anchor_store.initialize(genesis)
        if anchor_store.load()!=genesis:
            raise Unavailable()
        return genesis
    except Exception:
        # Never overwrite or automatically repair a partially initialized pair.
        raise Unavailable() from None


class PersistentRecoveryGate:
    def __init__(self,path,ledger_key,anchor_store,*,witness=None,admin_audit=None,admin_keys=None,emergency=None,credential_registry=None,credential_checkpoint=None):
        _key(ledger_key)
        self.path=Path(path)
        self._key=ledger_key
        self._anchor=anchor_store
        self._witness=witness
        if witness is not None:
            from app.quality_custody_repair import WitnessStore
            if type(witness) is not WitnessStore:
                raise Unavailable()
            witness.assert_separate(self._key)
            if witness.root.resolve() in {self.path.parent.resolve(),anchor_store.root.resolve()}:
                raise Unavailable()
        self._admin_audit=admin_audit
        if admin_audit is not None:
            from app.quality_admin_repair_audit import AdminRepairAudit
            if type(admin_audit) is not AdminRepairAudit or witness is None:
                raise Unavailable()
            admin_audit.assert_separate(self._key,witness._key)
            roots=(self.path.parent,anchor_store.root,witness.root,admin_audit.root,admin_audit._anchor.root)
            if len({p.resolve() for p in roots})!=len(roots):
                raise Unavailable()
        self._admin_keys=None
        if admin_keys is not None:
            from app.quality_custody_repair import ROLES
            if admin_audit is None or type(admin_keys) is not dict or set(admin_keys)!=set(ROLES):
                raise Unavailable()
            for k in admin_keys.values():
                _key(k)
            if len({self._key,*admin_keys.values(),witness._key,admin_audit._key})!=5:
                raise Unavailable()
            self._admin_keys=dict(admin_keys)
        self._emergency=emergency
        if emergency is not None:
            from app.quality_custody_emergency import EmergencyStop
            if type(emergency) is not EmergencyStop or self._admin_keys is None:
                raise Unavailable()
            emergency.assert_separate(self._key,witness._key,admin_audit._key,*self._admin_keys.values())
            roots=(self.path.parent,anchor_store.root,witness.root,admin_audit.root,
                   admin_audit._anchor.root,emergency.root,emergency._anchor.root)
            if len({p.resolve() for p in roots})!=len(roots):
                raise Unavailable()
        self._credential_registry=credential_registry
        self._credential_checkpoint=credential_checkpoint
        if credential_registry is not None:
            from app.quality_admin_credential_registry import AdminCredentialRegistry
            if type(credential_registry) is not AdminCredentialRegistry or emergency is None:
                raise Unavailable()
            credential_registry.assert_separate(self._key,witness._key,admin_audit._key,
                                                emergency._key,emergency._authority,*self._admin_keys.values())
            roots=(*roots,credential_registry.root,credential_registry._anchor.root)
            if len({p.resolve() for p in roots})!=len(roots):
                raise Unavailable()
            if credential_checkpoint is not None:
                _checkpoint(credential_checkpoint)
        elif credential_checkpoint is not None:
            raise Unavailable()
        _private_directory(self.path.parent)

    @contextmanager
    def _operation_guard(self):
        # Lock order: emergency -> credential lifecycle -> SQLite -> external
        # checkpoints. Rotation never acquires the emergency or SQLite lock.
        with ExitStack() as stack:
            instance=self._anchor.load().instance
            if self._emergency is not None:
                stack.enter_context(self._emergency.guard(instance))
            if self._credential_registry is not None:
                _checkpoint(self._credential_checkpoint)
                if self._credential_checkpoint.instance!=instance:
                    raise Unavailable()
                stack.enter_context(self._credential_registry.guard(self._credential_checkpoint,self._admin_keys))
            yield

    def _profile(self):
        if self._admin_keys is None:
            return None
        # Bind the selected local trust stores and role keys without exporting
        # them. An audited ledger cannot reopen with an omitted or new profile.
        from app.quality_custody_repair import ROLES
        roots=[self.path,self._anchor.root,self._witness.root,self._admin_audit.root,self._admin_audit._anchor.root]
        fields=[[str(p.resolve()) for p in roots],
                fingerprint(self._witness._key),fingerprint(self._admin_audit._key),
                [[r,fingerprint(self._admin_keys[r])] for r in ROLES]]
        if self._emergency is not None:
            fields.append([str(self._emergency.root.resolve()),str(self._emergency._anchor.root.resolve()),
                           fingerprint(self._emergency._key),fingerprint(self._emergency._authority)])
        if self._credential_registry is not None:
            registry=self._credential_registry
            fields[3]=["versioned-roles",list(ROLES)]
            fields.append([str(registry.root.resolve()),str(registry._anchor.root.resolve()),
                           fingerprint(registry._key),
                           [[r,fingerprint(k)] for r,k in sorted(registry._authorities.items())]])
        return _mac(self._key,b"mandatory-audit-profile",fields)

    def _genesis(self,db,instance):
        schema=db.execute("PRAGMA user_version").fetchone()[0]
        if schema==SCHEMA:
            if self._admin_keys is not None or db.execute("SELECT instance FROM meta LIMIT 2").fetchall()!=[(instance,)]:
                raise Unavailable()
            return _mac(self._key,b"genesis",[instance])
        if schema in (AUDITED_SCHEMA,EMERGENCY_SCHEMA,LIFECYCLE_SCHEMA):
            if ((schema in (EMERGENCY_SCHEMA,LIFECYCLE_SCHEMA))!=(self._emergency is not None)
                    or (schema==LIFECYCLE_SCHEMA)!=(self._credential_registry is not None)):
                raise Unavailable()
            profile=self._profile()
            if profile is None or db.execute("SELECT instance,profile FROM meta LIMIT 2").fetchall()!=[(instance,profile)]:
                raise Unavailable()
            return _mac(self._key,b"genesis-audited",[instance,profile])
        raise Unavailable()

    def __repr__(self):
        return "<PersistentRecoveryGate redacted>"

    def _verify(self,db,expected):
        _checkpoint(expected)
        schema=db.execute("SELECT name,type FROM sqlite_master WHERE name NOT GLOB 'sqlite_*'").fetchall()
        if (db.execute("PRAGMA application_id").fetchone()[0]!=APP_ID
                or set(schema)!={("meta","table"),("consumed","table")}):
            raise Unavailable()
        head=self._genesis(db,expected.instance)
        used=set()
        count=0
        last_at=0
        for seq,at,reg,binding,a,b,prev,tag in db.execute("SELECT seq,at,registry_tag,binding_tag,approval_a,approval_b,previous,tag FROM consumed ORDER BY seq"):
            count+=1
            if (count>MAX_EVENTS or seq!=count or type(at) is not int or not last_at<=at<=MAX_TIME
                    or not all(_hex(x) for x in (reg,binding,a,b,prev,tag))
                    or a>=b or a in used or b in used or prev!=head):
                raise Unavailable()
            actual=_mac(self._key,b"event",[expected.instance,seq,at,reg,binding,a,b,prev])
            if not hmac.compare_digest(actual,tag):
                raise Unavailable()
            used.update((a,b))
            head=tag
            last_at=at
        if count!=expected.count or not hmac.compare_digest(head,expected.head):
            raise Unavailable()
        return used,last_at

    def resolve(self,**kwargs):
        """Single use of EACH approval, across restarts and concurrent handles."""
        try:
            with self._operation_guard():
                return self._resolve(**kwargs)
        except Exception:
            raise Unavailable() from None

    def _resolve(self,**kwargs):
        approvals=kwargs.get("approvals")
        if (type(approvals) is not tuple or len(approvals)!=2
                or any(type(a) is not Approval for a in approvals)):
            raise Unavailable()
        a,b=sorted(_approval_hash(x.tag) for x in approvals)
        if a==b:
            raise Unavailable()
        try:
            # A separate ledger authentication key is required.
            keys=[kwargs["registry_key"],*kwargs["custodian_keys"].values(),*kwargs["material"].values()]
            if any(fingerprint(k)==fingerprint(self._key) for k in keys):
                raise Unavailable()
            if self._witness is not None:
                self._witness.assert_separate(*keys)
            if self._admin_audit is not None:
                self._admin_audit.assert_separate(*keys)
            if self._emergency is not None:
                self._emergency.assert_separate(*keys)
            if self._credential_registry is not None:
                self._credential_registry.assert_separate(*keys)
            if self._admin_keys is not None and any(
                    hmac.compare_digest(k,admin) for k in keys for admin in self._admin_keys.values()):
                raise Unavailable()
            info=self.path.lstat()
            if (not stat.S_ISREG(info.st_mode) or info.st_nlink!=1 or info.st_uid!=os.geteuid()
                    or stat.S_IMODE(info.st_mode)&0o077):
                raise Unavailable()
            with closing(sqlite3.connect(self.path.resolve(strict=True).as_uri()+"?mode=rw",uri=True,timeout=3)) as db:
                db.execute("PRAGMA trusted_schema=OFF")
                db.execute("PRAGMA synchronous=FULL")
                with db:
                    db.execute("BEGIN IMMEDIATE")
                    expected=self._anchor.load()
                    if self._admin_audit is not None:
                        self._admin_audit.assert_ready(expected)
                    used,last_at=self._verify(db,expected)
                    now=kwargs["now"]
                    if a in used or b in used or expected.count>=MAX_EVENTS or type(now) is not int or not last_at<=now<=MAX_TIME:
                        raise Unavailable()
                    resolved=resolve_recovery(**kwargs)
                    seq=expected.count+1
                    reg=kwargs["expected_registry_tag"]
                    binding=kwargs["expected_binding_tag"]
                    tag=_mac(self._key,b"event",[expected.instance,seq,now,reg,binding,a,b,expected.head])
                    db.execute("INSERT INTO consumed VALUES(?,?,?,?,?,?,?,?)",(seq,now,reg,binding,a,b,expected.head,tag))
                    new=Checkpoint(expected.instance,seq,tag)
                    self._verify(db,new)
                    if self._witness is not None:
                        self._witness.record(expected,new)
            # Commit precedes external publication. A crash or CAS refusal
            # leaves a fail-closed mismatch and never returns key material.
            self._anchor.compare_and_set(expected,new)
            if self._anchor.load()!=new:
                raise Unavailable()
            return resolved
        except Exception:
            raise Unavailable() from None
