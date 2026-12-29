"""IND31-A: offline, fail-closed module acceptance contract, not deployment."""
from dataclasses import dataclass
from hashlib import sha256
import json
import re

from app.rbac_policy import MODULES, LEGACY_ROUTES, READ_ONLY

_SHA = re.compile(r"[0-9a-f]{40}")
_DIGEST = re.compile(r"[0-9a-f]{64}")
_BASE = {
    "route_contract": "local_synthetic",
    "tenant_isolation": "staging_synthetic",
    "role_permissions": "staging_synthetic",
    "audit_trace": "staging_synthetic",
    "data_lifecycle": "staging_synthetic",
    "bounded_operations": "staging_synthetic",
}
_GLOBAL = {
    "security_ci_reconciled": "independent_review",
    "independent_security_assessment": "independent_review",
    "isolated_staging": "staging_synthetic",
    "tls_transport": "staging_synthetic",
    "operational_recovery": "staging_synthetic",
    "observability_incident_drill": "staging_synthetic",
    "privacy_review": "independent_review",
    "external_integration_controls": "staging_synthetic",
    "commercial_acceptance": "independent_review",
}


@dataclass(frozen=True)
class ModuleContract:
    module: str
    mode: str
    routes: tuple[tuple[str, str], ...]
    route_digest: str
    controls: tuple[tuple[str, str], ...]


@dataclass(frozen=True)
class ReadinessReport:
    candidate_sha: str
    status: str
    modules_total: int
    modules_with_complete_evidence: int
    module_controls_total: int
    module_controls_passed: int
    global_controls_total: int
    global_controls_passed: int
    reasons: tuple[str, ...]
    staging_deployment: str = "BLOCKED"
    production_promotion: str = "BLOCKED"


def contracts():
    result = {}
    if set(LEGACY_ROUTES.values()) != set(MODULES):
        raise RuntimeError("MODULE_ROUTE_CLASSIFICATION_INCOMPLETE")
    for module in sorted(MODULES):
        routes = tuple(sorted((method, path) for (method, path), owner in LEGACY_ROUTES.items() if owner == module))
        if not routes:
            raise RuntimeError("MODULE_WITHOUT_ROUTE")
        digest = sha256(json.dumps(routes, separators=(",", ":")).encode("utf-8")).hexdigest()
        consultative = module in READ_ONLY
        controls = dict(_BASE)
        # Consultative pilot must not be represented as an operational executor.
        if consultative:
            controls["read_only_and_no_external_effect"] = "staging_synthetic"
        else:
            controls.update(workflow_transitions="staging_synthetic",
                            idempotency_and_conflict="staging_synthetic",
                            human_approval_boundary="staging_synthetic")
        result[module] = ModuleContract(module, "consultative_pilot" if consultative else "workflow_pilot",
                                        routes, digest, tuple(sorted(controls.items())))
    return result


def global_contract():
    return dict(_GLOBAL)


def _valid_sha(value):
    return isinstance(value, str) and _SHA.fullmatch(value) is not None


def _valid_digest(value):
    return isinstance(value, str) and _DIGEST.fullmatch(value) is not None


def _valid_receipt(receipt, *, candidate_sha, scope, module=None, route_digest=None):
    if not isinstance(receipt, dict):
        return False
    keys = {"candidate_sha", "scope", "status", "synthetic_only", "artifact_sha256"}
    if module is not None:
        keys |= {"module", "route_digest"}
    if set(receipt) != keys:
        return False
    if (receipt["candidate_sha"] != candidate_sha or receipt["scope"] != scope
            or receipt["status"] != "PASS" or receipt["synthetic_only"] is not True
            or not _valid_digest(receipt["artifact_sha256"])):
        return False
    return module is None or (receipt["module"] == module and receipt["route_digest"] == route_digest)


def evaluate(*, expected_sha, module_evidence, global_evidence):
    """Evaluate exact-candidate evidence from trusted independent reviewers.

    Route classification is inventory, not access authorization. The caller
    must authenticate evidence provenance, actual test scope and reviewer
    independence; receipt SHA fields alone are not cryptographic attestation.
    A complete result remains HUMAN_REVIEW_REQUIRED, never deployment.
    """
    catalog = contracts()
    count = sum(len(item.controls) for item in catalog.values())
    reasons = []
    sha = expected_sha if _valid_sha(expected_sha) else ""
    if not sha:
        return ReadinessReport("", "BLOCKED", len(catalog), 0, count, 0, len(_GLOBAL), 0,
                               ("CANDIDATE_SHA_INVALID",))
    if not isinstance(module_evidence, dict):
        module_evidence = {}
        reasons.append("MODULE_EVIDENCE_INVALID")
    if set(module_evidence) - set(catalog):
        reasons.append("UNKNOWN_MODULE_EVIDENCE")
    if not isinstance(global_evidence, dict):
        global_evidence = {}
        reasons.append("GLOBAL_EVIDENCE_INVALID")
    if set(global_evidence) - set(_GLOBAL):
        reasons.append("UNKNOWN_GLOBAL_EVIDENCE")
    fully, passed, global_passed = 0, 0, 0
    for module, contract in catalog.items():
        supplied = module_evidence.get(module)
        if not isinstance(supplied, dict):
            reasons.append(f"MODULE:{module}:MISSING")
            continue
        expected = dict(contract.controls)
        if set(supplied) - set(expected):
            reasons.append(f"MODULE:{module}:UNKNOWN_CONTROL")
        mod_passed = 0
        for control, scope in contract.controls:
            if _valid_receipt(supplied.get(control), candidate_sha=sha, scope=scope,
                              module=module, route_digest=contract.route_digest):
                mod_passed += 1
            else:
                reasons.append(f"MODULE:{module}:{control}:BLOCKED")
        passed += mod_passed
        if mod_passed == len(expected) and set(supplied) == set(expected):
            fully += 1
    for control, scope in sorted(_GLOBAL.items()):
        if _valid_receipt(global_evidence.get(control), candidate_sha=sha, scope=scope):
            global_passed += 1
        else:
            reasons.append(f"GLOBAL:{control}:BLOCKED")
    return ReadinessReport(sha, "BLOCKED" if reasons else "HUMAN_REVIEW_REQUIRED",
                           len(catalog), fully, count, passed, len(_GLOBAL), global_passed,
                           tuple(reasons))
