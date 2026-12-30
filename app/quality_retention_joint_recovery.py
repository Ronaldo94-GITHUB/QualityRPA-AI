"""IND34-C3-B2: bind two-store recovery evidence. No promotion or replay."""
from dataclasses import asdict, dataclass, field
from datetime import date
import hashlib
import hmac
import json

from app.identity import Unavailable
from app.quality_document_retention import Policy, plan_retention, TENANTS
from app.quality_retention_review import Inventory
from app.quality_retention_recovery import Evidence, _hex, _key
from app.quality_retention_backup import Receipt, receipt_json, recover_bundle

DOMAIN=b"QualityRPA/IND34-C3-B2/joint-recovery/v1"


def _digest(data):
    return hashlib.sha256(json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode("ascii")).hexdigest()


@dataclass(frozen=True)
class TenantSnapshot:
    tenant:str
    policy_version:int
    policy_digest:str=field(repr=False)
    revision_digest:str=field(repr=False)
    hold_digest:str=field(repr=False)
    revision_count:int


@dataclass(frozen=True)
class JointEvidence:
    receipt_digest:str
    audit_tag:str=field(repr=False)
    pg_manifest_digest:str
    cutoff:tuple[TenantSnapshot,...]
    latest:tuple[TenantSnapshot,...]
    tag:str=field(repr=False)


def inventory_fingerprint(snapshot,tenant):
    if (type(snapshot) is not Inventory or type(snapshot.policy) is not Policy
            or snapshot.policy.tenant!=tenant or tenant not in TENANTS or snapshot.complete is not True
            or type(snapshot.hold_versions) is not tuple):
        raise Unavailable()
    plan_retention(snapshot.policy,date(2100,12,31),snapshot.revisions,inventory_complete=True,review_authorized=False)
    holds={}
    for entry in snapshot.hold_versions:
        if (type(entry) is not tuple or len(entry)!=2 or type(entry[0]) is not str
                or type(entry[1]) is not int or not 0<=entry[1]<=999999999 or entry[0] in holds):
            raise Unavailable()
        holds[entry[0]]=entry[1]
    if set(holds)!={r.record for r in snapshot.revisions} or any(holds[r.record]==0 and r.hold!="unknown" for r in snapshot.revisions):
        raise Unavailable()
    revisions=[]
    states=[]
    for r in sorted(snapshot.revisions,key=lambda r:r.record):
        d=asdict(r)
        d.pop("hold")
        d["created_date"]=r.created_date.isoformat()
        d["last_date"]=r.last_date.isoformat()
        revisions.append(d)
        states.append((r.record,r.hold,holds[r.record]))
    return TenantSnapshot(tenant,snapshot.policy.version,_digest(asdict(snapshot.policy)),
                          _digest(revisions),_digest(states),len(revisions))


def observe(reader):
    """Sequential scoped reads; caller must quiesce all writers at cutoff."""
    try:
        return tuple(inventory_fingerprint(reader.read(t),t) for t in TENANTS)
    except Exception:
        raise Unavailable() from None


def _snapshots(items):
    if type(items) is not tuple or len(items)!=len(TENANTS):
        raise Unavailable()
    for t,r in zip(TENANTS,items):
        if (type(r) is not TenantSnapshot or r.tenant!=t or type(r.policy_version) is not int
                or not 1<=r.policy_version<=999999999 or type(r.revision_count) is not int
                or not 1<=r.revision_count<=4096
                or not all(_hex(d,64) for d in (r.policy_digest,r.revision_digest,r.hold_digest))):
            raise Unavailable()


def seal_joint(receipt,evidence,pg_manifest_digest,cutoff,latest,key):
    _key(key)
    if (type(receipt) is not Receipt or type(evidence) is not Evidence
            or receipt.checkpoint!=evidence.cutoff.checkpoint or not _hex(evidence.tag,64)
            or not _hex(pg_manifest_digest,64)):
        raise Unavailable()
    _snapshots(cutoff)
    _snapshots(latest)
    for old,new in zip(cutoff,latest):
        if (new.policy_version<old.policy_version or new.revision_count<old.revision_count
                or (new.policy_version==old.policy_version and new.policy_digest!=old.policy_digest)):
            raise Unavailable()
    digest=hashlib.sha256(receipt_json(receipt).encode("ascii")).hexdigest()
    body={"receipt_digest":digest,"audit_tag":evidence.tag,"pg_manifest_digest":pg_manifest_digest,
          "cutoff":[asdict(r) for r in cutoff],"latest":[asdict(r) for r in latest]}
    tag=hmac.new(key,DOMAIN+b"\0"+json.dumps(body,sort_keys=True,separators=(",",":")).encode("ascii"),hashlib.sha256).hexdigest()
    return JointEvidence(digest,evidence.tag,pg_manifest_digest,cutoff,latest,tag)


def verify_pair(receipt,evidence,joint,expected_tag,manifest_digest,key):
    """Must pass before starting a restored PostgreSQL cluster."""
    if (type(joint) is not JointEvidence or not _hex(expected_tag,64) or not _hex(joint.tag,64)
            or not _hex(manifest_digest,64) or manifest_digest!=joint.pg_manifest_digest):
        raise Unavailable()
    actual=seal_joint(receipt,evidence,manifest_digest,joint.cutoff,joint.latest,key)
    if actual!=joint or not hmac.compare_digest(joint.tag,expected_tag):
        raise Unavailable()


def reconcile_joint(root,receipt,evidence,expected_audit_tag,joint,expected_joint_tag,manifest_digest,
                    restored_reader,audit_key,evidence_key,backup_key,joint_key,*,writer_logins_disabled):
    for key in (audit_key,evidence_key,backup_key,joint_key):
        _key(key)
    if len({audit_key,evidence_key,backup_key,joint_key})!=4 or writer_logins_disabled is not True:
        raise Unavailable()
    verify_pair(receipt,evidence,joint,expected_joint_tag,manifest_digest,joint_key)
    restored=observe(restored_reader)
    if restored!=joint.cutoff:
        raise Unavailable()
    audit=recover_bundle(root,receipt.snapshot_id,receipt,evidence,expected_audit_tag,audit_key,evidence_key,backup_key)
    results=[]
    for old,new in zip(restored,joint.latest):
        results.append((old.tenant,old.policy_digest!=new.policy_digest,
                        old.hold_digest!=new.hold_digest,old.revision_digest!=new.revision_digest))
    return {"tenants":tuple(results),"audit_rows":audit["rows"],"quarantine_removed":audit["quarantine_removed"],
            "manual_review_required":True,"automatic_replay":False,"approval_reactivation":False,
            "session_reactivation":False,"disposal_authorized":False,"production":False}
