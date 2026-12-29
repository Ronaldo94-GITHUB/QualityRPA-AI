"""Offline reconciliation of trusted CI evidence; never grants deployment."""
from dataclasses import dataclass
import hashlib
import json
import re
from urllib.parse import quote

from packaging.version import Version

SHA = re.compile(r"[0-9a-f]{40}")
DIGEST = re.compile(r"[0-9a-f]{64}")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,119}")
SOURCE = re.compile(r"(app|scripts)/[A-Za-z0-9_./-]+\.py")
SCOPE = "tracked Python app/scripts; targeted AST literals only"
MAX_PACKAGES = 1500
MAX_FILES = 3000


class InvalidEvidence(ValueError):
    pass


@dataclass(frozen=True)
class EvidenceResult:
    candidate_sha: str
    status: str
    reasons: tuple[str, ...]
    staging_deployment: str = "BLOCKED"
    production_promotion: str = "BLOCKED"


def inventory_digest(installed):
    if not isinstance(installed, dict) or not 0 < len(installed) <= MAX_PACKAGES:
        raise InvalidEvidence()
    clean = {}
    for name, version in installed.items():
        if not isinstance(name, str) or not PACKAGE.fullmatch(name):
            raise InvalidEvidence()
        if not isinstance(version, str) or len(version) > 100:
            raise InvalidEvidence()
        clean[name] = str(Version(version))
    encoded = json.dumps(clean, sort_keys=True, separators=(",", ":")).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


def _bom(report, head):
    if not isinstance(report, dict) or report.get("bomFormat") != "CycloneDX" or report.get("specVersion") != "1.6":
        raise InvalidEvidence()
    component = report.get("metadata", {}).get("component", {})
    root = "qualityrpa-ai@" + head
    if (component.get("type") != "application" or component.get("name") != "QualityRPA-AI"
            or component.get("version") != head or component.get("bom-ref") != root):
        raise InvalidEvidence()
    components, graph = report.get("components"), report.get("dependencies")
    if not isinstance(components, list) or not 0 < len(components) <= MAX_PACKAGES:
        raise InvalidEvidence()
    installed, refs = {}, {root}
    for item in components:
        if not isinstance(item, dict) or item.get("type") != "library":
            raise InvalidEvidence()
        name, version = item.get("name"), item.get("version")
        if not isinstance(name, str) or not PACKAGE.fullmatch(name) or name in installed:
            raise InvalidEvidence()
        if not isinstance(version, str) or len(version) > 100 or str(Version(version)) != version:
            raise InvalidEvidence()
        ref = "pkg:pypi/" + name + "@" + quote(version, safe="")
        if item.get("bom-ref") != ref or item.get("purl") != ref:
            raise InvalidEvidence()
        installed[name] = version
        refs.add(ref)
    if not isinstance(graph, list) or len(graph) != len(refs):
        raise InvalidEvidence()
    seen = set()
    for edge in graph:
        if not isinstance(edge, dict):
            raise InvalidEvidence()
        ref, targets = edge.get("ref"), edge.get("dependsOn")
        if not isinstance(ref, str) or ref not in refs or ref in seen or not isinstance(targets, list) or len(targets) > MAX_PACKAGES:
            raise InvalidEvidence()
        if any(not isinstance(target, str) or target not in refs or target == root for target in targets) or len(set(targets)) != len(targets):
            raise InvalidEvidence()
        seen.add(ref)
        if ref == root and not targets:
            raise InvalidEvidence()
    if seen != refs:
        raise InvalidEvidence()
    return installed


def _static(report, head):
    if not isinstance(report, dict) or report.get("head") != head or report.get("scope") != SCOPE:
        raise InvalidEvidence()
    if report.get("status") != "PASS" or report.get("findings") != []:
        raise InvalidEvidence()
    manifest = report.get("source_manifest")
    if not isinstance(manifest, list) or not 0 < len(manifest) <= MAX_FILES or type(report.get("files_scanned")) is not int or report["files_scanned"] != len(manifest):
        raise InvalidEvidence()
    result = {}
    for row in manifest:
        if not isinstance(row, dict):
            raise InvalidEvidence()
        path, raw, canonical = row.get("file"), row.get("sha256"), row.get("python_source_sha256")
        if not isinstance(path, str) or not SOURCE.fullmatch(path) or any(p in {"", ".", ".."} for p in path.split("/")) or path in result:
            raise InvalidEvidence()
        if not isinstance(raw, str) or not DIGEST.fullmatch(raw) or not isinstance(canonical, str) or not DIGEST.fullmatch(canonical):
            raise InvalidEvidence()
        result[path] = canonical
    return result


def _scan_reasons(scanner, head, installed):
    reasons = []
    if not isinstance(scanner, dict) or scanner.get("head") != head:
        return ["SCANNER_MISSING_OR_STALE"]
    if scanner.get("project_unchanged") is not True or scanner.get("production_promotion") != "BLOCKED":
        reasons.append("SCANNER_SCOPE_INVALID")
    if scanner.get("inventory_sha256") != inventory_digest(installed):
        reasons.append("SCANNER_INVENTORY_MISMATCH")
    for key, reason in (("dependency_audit", "DEPENDENCY_SCAN_NOT_CLEAN"),
                        ("tracked_snapshot", "TRACKED_SECRET_SCAN_NOT_CLEAN"),
                        ("reachable_git_history", "HISTORICAL_SECRET_SCAN_NOT_CLEAN")):
        row = scanner.get(key)
        if not isinstance(row, dict) or row.get("status") != "PASS" or type(row.get("findings")) is not int or row["findings"] != 0:
            reasons.append(reason)
            continue
        if key == "dependency_audit" and (type(row.get("packages_scanned")) is not int or row["packages_scanned"] != len(installed)):
            reasons.append("SCANNER_COVERAGE_MISMATCH")
        if key == "tracked_snapshot" and (type(row.get("tracked_files")) is not int or row["tracked_files"] <= 0):
            reasons.append("SCANNER_TRACKED_SCOPE_MISSING")
    return reasons


def reconcile(*, expected_sha, windows_bom, linux_bom, windows_static, linux_static, scanner):
    """Called with independently retrieved, exact-run evidence from GitHub.

    Validates consistency, not provenance, signatures, API access or CVEs.
    A clean result still requires human review and both deployments stay blocked.
    """
    if not isinstance(expected_sha, str) or not SHA.fullmatch(expected_sha):
        return EvidenceResult("", "BLOCKED", ("CANDIDATE_SHA_INVALID",))
    head = expected_sha
    reasons = []
    try:
        win, linux = _bom(windows_bom, head), _bom(linux_bom, head)
        # Review only the observed platform distinction, not arbitrary drift.
        if set(win) - set(linux) != {"colorama"} or set(linux) - set(win) or any(win[n] != linux[n] for n in set(win) & set(linux)):
            reasons.append("PLATFORM_INVENTORY_DRIFT")
    except (ValueError, TypeError, AttributeError, KeyError):
        win = None
        reasons.append("SBOM_INVALID_OR_STALE")
    try:
        if _static(windows_static, head) != _static(linux_static, head):
            reasons.append("PLATFORM_SOURCE_DRIFT")
    except (ValueError, TypeError, AttributeError, KeyError):
        reasons.append("STATIC_INVALID_OR_STALE")
    if win is None:
        reasons.append("SCANNER_INVENTORY_UNVERIFIED")
    else:
        reasons.extend(_scan_reasons(scanner, head, win))
    return EvidenceResult(head, "BLOCKED" if reasons else "HUMAN_REVIEW_REQUIRED", tuple(reasons))


def review_candidate(*, ci, windows_bom, linux_bom, windows_static, linux_static, scanner):
    """Combined CI and content gate. The collector must bind inputs to one run."""
    from app.security_release_gate import evaluate
    if not isinstance(ci, dict):
        return EvidenceResult("", "BLOCKED", ("CI_METADATA_INVALID",))
    try:
        ci_result = evaluate(**ci)
    except (TypeError, ValueError, KeyError, AttributeError):
        return EvidenceResult("", "BLOCKED", ("CI_METADATA_INVALID",))
    evidence_result = reconcile(expected_sha=ci_result.candidate_sha,
                                windows_bom=windows_bom, linux_bom=linux_bom,
                                windows_static=windows_static, linux_static=linux_static,
                                scanner=scanner)
    reasons = tuple(dict.fromkeys(ci_result.reasons + evidence_result.reasons))
    return EvidenceResult(ci_result.candidate_sha,
                          "BLOCKED" if reasons else "HUMAN_REVIEW_REQUIRED", reasons)
