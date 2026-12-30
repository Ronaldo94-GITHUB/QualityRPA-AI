"""IND34-C3-B16: offline operational evidence reconciliation (no deployment)."""
from dataclasses import dataclass
import hashlib
import re

REPOSITORY="Ronaldo94-GITHUB/QualityRPA-AI"
BRANCH="design/qualityrpa-ind32a-pilot"
WORKFLOW_ID=473805294
WORKFLOW_PATH=".github/workflows/qualityrpa-ind32-local.yml"
IDENTITY_JOB="IND32 authenticated synthetic review"
STORAGE_JOB="IND32 synthetic PostgreSQL quality storage"
B15_STEP="Disposable versioned administrative custody recovery and emergency freeze"
MAX_LOG_BYTES=16*1024*1024
SHA=re.compile(r"[0-9a-f]{40}")
DIGEST=re.compile(r"[0-9a-f]{64}")
LABEL=re.compile(r"^\d{4}-\d{2}-\d{2}T\S+Z\s+IND34C3B15_([A-Z0-9_]+)=(PASS|[0-9]+)\s*$")
REQUIRED_STEPS={
    STORAGE_JOB:("Checkout read only","Offline contract and executor tests",
                 "Real private PostgreSQL storage lab","Verify repository remains unchanged"),
    IDENTITY_JOB:("Checkout read only","Configure Python","Create disposable environment and install pinned dependencies",
                  "Synthetic MFA review and existing audit privacy regression",
                  "Consolidated fail-closed synthetic evidence gate (seven labs)",
                  "Disposable isolated process credential channels",
                  "Consolidated fail-closed document certification (five labs)",
                  "Disposable signed document capacity baseline",
                  "Disposable cold backup and quarantined document restore",
                  "Disposable recovery reconciliation and key history review",
                  "Disposable retention inventory and isolated reader roles",
                  "Disposable versioned retention inventory and authenticated MFA review",
                  "Disposable paired PostgreSQL and encrypted identity recovery",
                  "Disposable paired encrypted PostgreSQL and identity recovery",
                  "Disposable encrypted recovery with versioned key custody",
                  "Disposable encrypted recovery with persistent custody consumption",
                  "Disposable encrypted recovery after witnessed administrative reconciliation",
                  "Disposable audited custody recovery with mandatory pinned administrative profile",
                  B15_STEP,"Verify repository remains unchanged"),
}
# B11's observed 69 labels plus the 15 new B15 checks in the lab source.
REQUIRED_CASES=frozenset("""
CONTROL_KEYS_SEPARATE SOURCE_QUIESCED DISTINCT_KEYS ENCRYPTED_PG_BACKUP_VERIFIED
POST_CUTOFF_MFA_ACCEPTANCE SOURCE_TENANT_B_UNCHANGED SOURCE_TENANT_A_CHANGED
WRITER_ENABLED_DENIED MANIFEST_SUBSTITUTION_DENIED JOINT_TAG_SUBSTITUTION_DENIED
PACKAGE_TAG_SUBSTITUTION_DENIED WRONG_PG_KEY_DENIED FAILED_RESTORE_NO_DIRECTORY
EXACT_BACKUP_BINDING REGISTRY_ROTATED TWO_SCOPED_CUSTODIAN_RESPONSES
STALE_REGISTRY_DENIED STALE_APPROVALS_DENIED ONE_CUSTODIAN_DENIED WRONG_PACKAGE_DIGEST_DENIED
LOST_HISTORICAL_KEY_DENIED EXPIRED_APPROVAL_DENIED ADMIN_AND_WITNESS_KEYS_SEPARATE
AUDIT_KEY_SEPARATE LEDGER_GENESIS_EXTERNAL AUDIT_GENESIS_VERIFIED
MANDATORY_PROFILE_OMISSION_DENIED OMISSION_NO_RESTORE_OR_CONSUMPTION
CHILD_INTERRUPTED_AFTER_COMMIT ANCHOR_UNCHANGED_NO_RESTORE MISMATCH_BLOCKS_RECOVERY
READ_ONLY_WITNESSED_PLAN ONE_ADMIN_DENIED EXPIRED_ADMIN_DENIED ALTERNATIVE_ADMIN_KEYS_DENIED
OMITTED_PROFILE_REPAIR_ASSESSMENT_DENIED DENIALS_NO_AUDIT_INTENT ADMIN_REJECTIONS_NO_ADVANCE
FORWARD_ONLY_RECONCILIATION REPAIR_NO_RELEASE_OR_REPLAY ANCHORED_ADMIN_INTENT_AND_COMPLETION
REPAIR_PLAN_REPLAY_DENIED INTERRUPTED_APPROVALS_STILL_CONSUMED NO_RESTORE_BEFORE_FRESH_APPROVALS
FRESH_PAIR_WITHOUT_AUDIT_DENIED FRESH_PAIR_STILL_UNUSED LEDGER_EXTERNAL_COMMIT
REOPENED_LEDGER_REPLAY_DENIED RECOMBINED_APPROVAL_DENIED LEDGER_REJECTIONS_NO_APPEND
AUDIT_PRESERVED_AFTER_FRESH_RECOVERY HISTORICAL_KEY_VERSION_RESOLVED DECRYPTED_PG_MANIFEST_VERIFIED
PAIRED_MANIFEST_AUTHENTICATED PRIVATE_SOCKET_ONLY WRITER_LOGINS_DISABLED NO_ACTIVE_SIGNING_KEYS
RESTORED_EXACT_INVENTORY A_POST_CUTOFF_POLICY_HOLD_REVISION B_NO_CROSS_TENANT_CHANGE
POST_CUTOFF_DECISION_MISSING POST_CUTOFF_REQUEST_MISSING NO_REPLAY_OR_REACTIVATION
CUTOFF_REVISIONS_PRESERVED CUTOFF_RECEIPTS_PRESERVED FORCED_RLS_PRESERVED
REVOKED_KEY_DENIED_EVEN_WITH_DUAL_APPROVAL PRE_REVOCATION_REGISTRY_REPLAY_DENIED
RECOVERY_HISTORY_NO_REACTIVATION ALL_VERSIONED_CONTROL_KEYS_SEPARATE LIFECYCLE_GENESIS_ACTIVE
EMERGENCY_GENESIS_ACTIVE ADMIN_REVOCATION_PERSISTED STALE_GATE_REPAIR_DENIED
REVOKED_ROLE_REPAIR_DENIED ROTATED_ROLE_VERSION_ACTIVE PRE_ROTATION_APPROVAL_DENIED
MIXED_LIFECYCLE_APPROVALS_DENIED LIFECYCLE_DENIALS_NO_AUDIT_INTENT
FRESH_PAIR_STALE_LIFECYCLE_GATE_DENIED EMERGENCY_FREEZE_PERSISTED
FROZEN_POST_RESTORE_FRESH_PAIR_DENIED ROTATION_CANNOT_UNFREEZE
FREEZE_NO_FURTHER_CONSUMPTION_OR_AUDIT_CHANGE
""".split())
EXTERNAL_CONTROLS={
    "external_secret_vault":"independent_lab",
    "non_exportable_signing_keys":"independent_lab",
    "human_mfa_and_segregation":"independent_lab",
    "trusted_time":"independent_lab",
    "external_anchor_witness_audit":"independent_lab",
    "cross_host_disaster_recovery":"independent_lab",
    "incident_response_drill":"independent_lab",
    "monitoring_and_alerting":"independent_lab",
    "credential_rotation_runbook":"independent_review",
    "dependency_secret_security_review":"independent_review",
    "privileged_threat_assessment":"independent_review",
    "staging_isolation_plan":"independent_review",
}


@dataclass(frozen=True)
class OperationalReport:
    candidate_sha:str
    status:str
    local_cases_required:int
    local_cases_observed:int
    external_controls_required:int
    external_controls_passed:int
    blockers:tuple[str,...]
    staging_deployment:str="BLOCKED"
    production_promotion:str="BLOCKED"


def _positive(value):
    return type(value) is int and value>0


def _index(items,limit):
    if type(items) is not list or len(items)>limit:
        raise ValueError()
    out={}
    for row in items:
        if type(row) is not dict or type(row.get("name")) is not str or row["name"] in out:
            raise ValueError()
        out[row["name"]]=row
    return out


def _success(row):
    return row.get("status")=="completed" and row.get("conclusion")=="success"


def _lab_log(envelope,sha,run,job):
    if (type(envelope) is not dict or set(envelope)!={"head_sha","run_id","run_attempt","job_id","sha256","text"}
            or envelope["head_sha"]!=sha or envelope["run_id"]!=run["id"]
            or envelope["run_attempt"]!=run["run_attempt"] or envelope["job_id"]!=job["id"]
            or type(envelope["text"]) is not str or len(envelope["text"])>MAX_LOG_BYTES):
        raise ValueError()
    raw=envelope["text"].encode("utf-8")
    if len(raw)>MAX_LOG_BYTES or hashlib.sha256(raw).hexdigest()!=envelope["sha256"]:
        raise ValueError()
    cases={}
    for line in envelope["text"].splitlines():
        match=LABEL.fullmatch(line)
        if match is None:
            # An unexpected marker-shaped line is evidence of malformed or
            # unsuccessful output, not a reason to silently ignore it.
            if re.match(r"^\d{4}-\d{2}-\d{2}T\S+Z\s+IND34C3B15_",line):
                raise ValueError()
            continue
        name,value=match.groups()
        if name in cases:
            raise ValueError()
        cases[name]=value
    observed=sum(cases.get(name)=="PASS" for name in REQUIRED_CASES)
    valid=(set(cases)==REQUIRED_CASES|{"CASES","DISPOSABLE_CLUSTERS_REMOVED"}
           and observed==len(REQUIRED_CASES) and cases.get("CASES")==str(len(REQUIRED_CASES))
           and cases.get("DISPOSABLE_CLUSTERS_REMOVED")=="PASS")
    return observed,valid


def evaluate(*,expected_sha,observed_sha,run,jobs,identity_log,external_evidence):
    """Trusted collector input only. No secret values, no deploy operation.

    The collector must obtain current exact-candidate/latest-attempt evidence
    from authenticated GitHub and independently authenticate reviewer receipts.
    A report is not cryptographic remote attestation or staging authorization.
    """
    sha=expected_sha if type(expected_sha) is str and SHA.fullmatch(expected_sha) else ""
    reasons=[]
    observed=0
    external_passed=0
    if not sha or observed_sha!=sha:
        reasons.append("CANDIDATE_SHA_MISMATCH")
    try:
        if (type(run) is not dict or not _positive(run.get("id")) or not _positive(run.get("run_attempt"))
                or run.get("workflow_id")!=WORKFLOW_ID or run.get("path")!=WORKFLOW_PATH
                or run.get("repository",{}).get("full_name")!=REPOSITORY or run.get("head_branch")!=BRANCH
                or run.get("event")!="push" or run.get("head_sha")!=sha or not _success(run)):
            reasons.append("CI_RUN_SCOPE_OR_STATUS_INVALID")
        index=_index(jobs,16)
        if set(index)!=set(REQUIRED_STEPS):
            reasons.append("CI_JOB_SET_INVALID")
        ids=set()
        for name,required in REQUIRED_STEPS.items():
            job=index[name]
            if (not _positive(job.get("id")) or job["id"] in ids or job.get("run_id")!=run["id"]
                    or job.get("run_attempt")!=run["run_attempt"] or job.get("head_sha")!=sha or not _success(job)):
                reasons.append("CI_JOB_IDENTITY_OR_STATUS_INVALID:"+name)
            ids.add(job["id"])
            steps=_index(job.get("steps"),100)
            if any(not _success(steps.get(step,{})) for step in required):
                reasons.append("CI_REQUIRED_STEP_INVALID:"+name)
            if any(s.get("status")!="completed" or s.get("conclusion") not in ("success","skipped") for s in steps.values()):
                reasons.append("CI_UNSUCCESSFUL_STEP:"+name)
        observed,valid=_lab_log(identity_log,sha,run,index[IDENTITY_JOB])
        if not valid:
            reasons.append("B15_CASES_OR_CLEANUP_INCOMPLETE")
    except (ValueError,TypeError,AttributeError,KeyError,UnicodeError):
        reasons.append("CI_EVIDENCE_INVALID")
    if type(external_evidence) is not dict:
        external_evidence={}
        reasons.append("EXTERNAL_EVIDENCE_INVALID")
    if set(external_evidence)-set(EXTERNAL_CONTROLS):
        reasons.append("UNKNOWN_EXTERNAL_CONTROL")
    for name,scope in EXTERNAL_CONTROLS.items():
        row=external_evidence.get(name)
        if (type(row) is dict and set(row)=={"candidate_sha","scope","status","artifact_sha256","reviewer","synthetic_only"}
                and row["candidate_sha"]==sha and row["scope"]==scope and row["status"]=="PASS"
                and type(row["artifact_sha256"]) is str and DIGEST.fullmatch(row["artifact_sha256"])
                and type(row["reviewer"]) is str and 1<=len(row["reviewer"])<=128 and row["synthetic_only"] is True):
            external_passed+=1
        else:
            reasons.append("EXTERNAL_CONTROL_MISSING_OR_INVALID:"+name)
    return OperationalReport(sha,"BLOCKED" if reasons else "HUMAN_REVIEW_REQUIRED",len(REQUIRED_CASES),
                             observed,len(EXTERNAL_CONTROLS),external_passed,tuple(reasons))
