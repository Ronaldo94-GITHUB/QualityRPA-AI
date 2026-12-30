"""Offline CI evidence reconciliation. Never authorizes deployment."""
from dataclasses import dataclass
import re

REPOSITORY = "Ronaldo94-GITHUB/QualityRPA-AI"
WORKFLOW_ID = 469608426
CANDIDATE_REF = "refs/heads/security/qualityrpa-ind27a-audit-integrity"
IND31_REF = "refs/heads/security/qualityrpa-ind31a-prep"
REVIEW_REFS = (CANDIDATE_REF, IND31_REF)
_SHA = re.compile(r"[0-9a-f]{40}")
_COMMON = (
    "Checkout full history, read only",
    "Configure Python",
    "Create disposable project environment",
    "Install verified package manager",
    "Install audited dependency versions",
    "IND26 encrypted synthetic vault",
    "IND27-30 integrated security candidate",
    "Syntax and integrated regression",
    "IND21 frontend fixture regression",
    "Real loopback runtime smoke test",
    "IND22 isolated identity loopback",
    "IND22-B TOTP and offline recovery runtime",
    "IND23 scoped RBAC synthetic runtime",
    "IND24 zero trust tenant lifecycle runtime",
    "Verify repository remains unchanged",
    "IND30-B SBOM and targeted static policy",
)
_REQUIRED = {
    "Regression (windows-2025)": _COMMON + ("Dependency and Git secret audit (Windows)",),
    "Regression (ubuntu-24.04)": _COMMON,
    "IND25 disposable PostgreSQL RLS": (
        "Checkout synthetic migration and tests",
        "Real PostgreSQL isolation (private local socket only)",
        "Verify repository remains unchanged",
    ),
}
_SCANNER = "Dependency and Git secret audit (Windows)"


@dataclass(frozen=True)
class GateReport:
    candidate_sha: str
    status: str
    reasons: tuple[str, ...]
    production_promotion: str = "BLOCKED"
    staging_deployment: str = "BLOCKED"


def _sha(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def _positive_int(value):
    return type(value) is int and value > 0


def _indexed(items, maximum):
    if not isinstance(items, list) or len(items) > maximum:
        return None
    indexed = {}
    for item in items:
        if not isinstance(item, dict):
            return None
        name = item.get("name")
        if not isinstance(name, str) or not name or len(name) > 200 or name in indexed:
            return None
        indexed[name] = item
    return indexed


def evaluate(*, expected_sha, observed_sha, repository, ref, event, run, jobs, expected_ref=CANDIDATE_REF):
    """Evaluate metadata supplied by a trusted, independent CI collector.

    observed_sha must be the exact SHA queried via GitHub, not the baseline;
    run/jobs must originate from that query and one latest run attempt.
    This function cannot authenticate metadata or fetch CI itself. A clean
    result is only eligibility for human evidence review, never deployment.
    """
    sha = expected_sha if _sha(expected_sha) else ""
    reasons = []
    if not sha or not _sha(observed_sha) or observed_sha != expected_sha:
        reasons.append("CANDIDATE_SHA_MISMATCH")
    if repository != REPOSITORY or expected_ref not in REVIEW_REFS or ref != expected_ref or event != "push":
        reasons.append("CANDIDATE_SCOPE_MISMATCH")
    if not isinstance(run, dict):
        return GateReport(sha, "BLOCKED", tuple(reasons + ["CI_RUN_MISSING"]))
    if not _positive_int(run.get("id")) or type(run.get("workflow_id")) is not int or run["workflow_id"] != WORKFLOW_ID:
        reasons.append("CI_WORKFLOW_MISMATCH")
    if (run.get("head_sha") != expected_sha or not isinstance(expected_ref, str)
            or run.get("head_branch") != expected_ref.removeprefix("refs/heads/")
            or run.get("event") != event):
        reasons.append("CI_RUN_CANDIDATE_MISMATCH")
    if run.get("status") != "completed" or run.get("conclusion") != "success":
        reasons.append("CI_RUN_NOT_SUCCESSFUL")
    # Bind jobs to the run where the source supplies this metadata. Missing
    # fields are rejected: the collector must supply authoritative run ID.
    index = _indexed(jobs, 32)
    if index is None:
        return GateReport(sha, "BLOCKED", tuple(reasons + ["CI_JOB_LIST_INVALID"]))
    if set(index) != set(_REQUIRED):
        reasons.append("CI_JOB_SET_MISMATCH")
    seen_ids = set()
    for number, (name, expected_steps) in enumerate(_REQUIRED.items(), 1):
        job = index.get(name)
        label = f"JOB_{number}"
        if job is None:
            reasons.append(f"{label}_MISSING")
            continue
        jid = job.get("id")
        if not _positive_int(jid) or jid in seen_ids or not _positive_int(job.get("run_id")) or job["run_id"] != run.get("id"):
            reasons.append(f"{label}_IDENTITY_INVALID")
        else:
            seen_ids.add(jid)
        if job.get("status") != "completed" or job.get("conclusion") != "success":
            reasons.append(f"{label}_NOT_SUCCESSFUL")
        steps = _indexed(job.get("steps"), 100)
        if steps is None:
            reasons.append(f"{label}_STEPS_INVALID")
            continue
        for position, step in enumerate(expected_steps, 1):
            item = steps.get(step)
            if item is None or item.get("status") != "completed" or item.get("conclusion") != "success":
                reasons.append("SECRET_DEPENDENCY_SCAN_NOT_SUCCESSFUL" if step == _SCANNER else f"{label}_STEP_{position}_NOT_SUCCESSFUL")
        # Any failing, cancelled or in-progress extra step also blocks.
        for step in steps.values():
            if step.get("status") != "completed" or step.get("conclusion") not in ("success", "skipped"):
                reasons.append(f"{label}_UNSUCCESSFUL_STEP")
                break
    return GateReport(sha, "BLOCKED" if reasons else "HUMAN_REVIEW_REQUIRED", tuple(reasons))
