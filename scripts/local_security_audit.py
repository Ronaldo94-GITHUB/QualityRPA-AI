"""Read-only local audit of the project venv and available Git history."""
import ast
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import platform
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from datetime import datetime, timezone
from urllib.request import urlopen
import venv
import zipfile
from packaging.version import Version
from scripts.verify_hashed_lock import rows as lock_rows

PIP_AUDIT_VERSION = "2.10.1"
PIP_AUDIT_LOCK_SHA256 = "60d0f368d1ebd9e8dcfb401d6c77bf22108cf147db636158fbcdf1aafc43258b"
PIP_BOOTSTRAP_LOCK_SHA256 = "d23b3fd623be76cd574edcc29775bebb584dad5a0918703934bf9e1a5bf5bd8e"
GITLEAKS_VERSION = "8.30.1"
GITLEAKS_ARCHIVE = "gitleaks_8.30.1_windows_x64.zip"
GITLEAKS_SIZE = 8438883
GITLEAKS_SHA256 = "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"
GITLEAKS_URL = (
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/" + GITLEAKS_ARCHIVE
)
FINDINGS_EXIT = 7
EXPECTED_BRANCHES = {
    "lab/qualityrpa-b19h-consolidated-ci",
    "development/qualityrpa-v2", "development/qualityrpa-v3",
    "security/qualityrpa-ind27a-audit-integrity", "security/qualityrpa-ind31a-prep",
    "design/qualityrpa-ind32a-pilot",
    "lab/qualityrpa-b19d-audit",
    "lab/qualityrpa-b19e-reconciled",
}


class AuditError(RuntimeError):
    pass


def safe_text(value, limit=240):
    # Never pass raw secret/match/description values to this function.
    return "".join(c if c.isprintable() else "?" for c in str(value))[:limit]


def normalized_name(value):
    return re.sub(r"[-_.]+", "-", value).lower()


def parse_pip_report(report, inventory, returncode):
    if returncode not in (0, 1) or not isinstance(report, dict):
        raise AuditError("PIP_AUDIT_INCOMPLETE")
    dependencies = report.get("dependencies")
    if not isinstance(dependencies, list) or not inventory:
        raise AuditError("PIP_AUDIT_EMPTY_OR_INVALID")
    scanned = {}
    findings = []
    for item in dependencies:
        if not isinstance(item, dict) or item.get("skip_reason"):
            raise AuditError("PIP_AUDIT_SKIPPED_PACKAGE")
        name, version, vulns = item.get("name"), item.get("version"), item.get("vulns")
        if not isinstance(name, str) or not isinstance(version, str) or not isinstance(vulns, list):
            raise AuditError("PIP_AUDIT_INVALID_PACKAGE")
        key = normalized_name(name)
        if key in scanned:
            raise AuditError("PIP_AUDIT_AMBIGUOUS_INVENTORY")
        scanned[key] = version
        for vuln in vulns:
            if not isinstance(vuln, dict) or not isinstance(vuln.get("id"), str):
                raise AuditError("PIP_AUDIT_INVALID_FINDING")
            fixes = vuln.get("fix_versions", [])
            if not isinstance(fixes, list) or not all(isinstance(f, str) for f in fixes):
                raise AuditError("PIP_AUDIT_INVALID_FIX")
            findings.append({"package": safe_text(name), "version": safe_text(version),
                             "id": safe_text(vuln["id"]), "fix_versions": [safe_text(v) for v in fixes]})
    if scanned != inventory:
        raise AuditError("PIP_AUDIT_COVERAGE_MISMATCH")
    if (returncode == 0) != (not findings):
        raise AuditError("PIP_AUDIT_EXIT_MISMATCH")
    return {"status": "REVIEW_REQUIRED" if findings else "PASS",
            "packages_scanned": len(scanned), "findings": findings}


def parse_gitleaks_report(report, returncode):
    if returncode not in (0, FINDINGS_EXIT) or not isinstance(report, list):
        raise AuditError("GITLEAKS_INCOMPLETE")
    if (returncode == 0) != (not report):
        raise AuditError("GITLEAKS_EXIT_MISMATCH")
    sanitized = []
    for item in report:
        if not isinstance(item, dict) or not isinstance(item.get("RuleID"), str):
            raise AuditError("GITLEAKS_INVALID_FINDING")
        # Explicit allowlist; no Secret, Match, Message, Author or other raw fields.
        sanitized.append({"rule": safe_text(item["RuleID"]),
                          "file": safe_text(item.get("File", "")),
                          "line": item.get("StartLine") if type(item.get("StartLine")) is int else None,
                          "commit": safe_text(item.get("Commit", ""), 40)})
    return {"status": "REVIEW_REQUIRED" if sanitized else "PASS", "findings": sanitized}


def child_env():
    # Do not pass integration keys, provider credentials or arbitrary
    # token-bearing application environment variables to scanner subprocesses.
    allowed = {
        "PATH", "PATHEXT", "SYSTEMROOT", "WINDIR", "COMSPEC", "SYSTEMDRIVE",
        "TEMP", "TMP", "TMPDIR", "USERPROFILE", "LOCALAPPDATA", "APPDATA",
        "PROGRAMDATA", "HOME", "HOMEDRIVE", "HOMEPATH", "PROGRAMFILES",
        "PROGRAMFILES(X86)", "PROGRAMW6432", "PROCESSOR_ARCHITECTURE",
        "NUMBER_OF_PROCESSORS", "LANG", "LC_ALL",
    }
    return {k: v for k, v in os.environ.items() if k.upper() in allowed}


def run(args, cwd, timeout=600):
    # Output may contain sensitive material. Capture and do not echo it.
    return subprocess.run([str(arg) for arg in args], cwd=cwd, env=child_env(),
                          stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                          timeout=timeout, check=False)


def git(repo, *args):
    proc = run(["git", *args], repo)
    if proc.returncode:
        raise AuditError("GIT_COMMAND_FAILED")
    return proc.stdout


def verify_archive(path):
    if path.stat().st_size != GITLEAKS_SIZE:
        raise AuditError("GITLEAKS_SIZE_MISMATCH")
    with path.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    if digest != GITLEAKS_SHA256:
        raise AuditError("GITLEAKS_SHA256_MISMATCH")


def install_gitleaks(work):
    archive = work / GITLEAKS_ARCHIVE
    with urlopen(GITLEAKS_URL, timeout=60) as response, archive.open("wb") as out:
        remaining = GITLEAKS_SIZE + 1
        while remaining:
            chunk = response.read(min(65536, remaining))
            if not chunk:
                break
            out.write(chunk)
            remaining -= len(chunk)
    verify_archive(archive)
    binary = work / "gitleaks.exe"
    with zipfile.ZipFile(archive) as zipped, zipped.open("gitleaks.exe") as source, binary.open("wb") as target:
        shutil.copyfileobj(source, target)
    version = run([binary, "version"], work, 30)
    if version.returncode or version.stdout.decode("utf-8", errors="replace").strip().lstrip("v") != GITLEAKS_VERSION:
        raise AuditError("GITLEAKS_VERSION_MISMATCH")
    return binary


def inventory(site_packages):
    found = {}
    for distribution in importlib.metadata.distributions(path=[str(site_packages)]):
        name = normalized_name(distribution.metadata["Name"])
        if name in found:
            raise AuditError("AMBIGUOUS_INSTALLED_PACKAGE")
        found[name] = distribution.version
    if not found:
        raise AuditError("EMPTY_INSTALLED_ENVIRONMENT")
    return found


def scanner_evidence(head, installed, deps, current, history, unchanged):
    normalized = {name: str(Version(version)) for name, version in installed.items()}
    digest = hashlib.sha256(json.dumps(normalized, sort_keys=True, separators=(",", ":")).encode("ascii")).hexdigest()
    return {"head": head, "inventory_sha256": digest, "project_unchanged": unchanged,
            "production_promotion": "BLOCKED",
            "dependency_audit": {"status": deps["status"], "findings": len(deps["findings"]),
                                 "packages_scanned": deps.get("packages_scanned")},
            "tracked_snapshot": {"status": current["status"], "findings": len(current["findings"]),
                                 "tracked_files": current.get("tracked_files")},
            "reachable_git_history": {"status": history["status"], "findings": len(history["findings"])}}


def scanner_lock_inventory(repo):
    repo = Path(repo)
    lock = repo / "ci/locks/scanner-windows-x64-py312.txt"
    boot = repo / "ci/pip-bootstrap.txt"
    data = lock.read_bytes()
    bootstrap = boot.read_bytes()
    if (hashlib.sha256(data).hexdigest() != PIP_AUDIT_LOCK_SHA256
            or hashlib.sha256(bootstrap).hexdigest() != PIP_BOOTSTRAP_LOCK_SHA256):
        raise AuditError("SCANNER_OR_BOOTSTRAP_LOCK_DRIFT")
    pinned = lock_rows(data.decode("utf-8"), hashed=True)
    base = lock_rows(bootstrap.decode("utf-8"), hashed=True)
    if (len(pinned) != 29 or set(base) != {"pip"} or pinned.get("pip") != base["pip"]
            or pinned.get("pip-audit", (None,))[0] != PIP_AUDIT_VERSION):
        raise AuditError("SCANNER_LOCK_COVERAGE_MISMATCH")
    return lock, boot, {name: version for name, (version, _) in pinned.items()}


def audit_dependencies(work, site_packages, installed):
    repo = Path(__file__).resolve().parents[1]
    lock, boot, expected = scanner_lock_inventory(repo)
    auditor = work / "audit-venv"
    venv.EnvBuilder(with_pip=True).create(auditor)
    py = auditor / "Scripts" / "python.exe"
    common = [py, "-m", "pip", "--isolated", "install", "--disable-pip-version-check",
              "--no-input", "--no-cache-dir", "--index-url", "https://pypi.org/simple",
              "--only-binary=:all:", "--require-hashes"]
    if run(common + ["--no-deps", "-r", boot], work, 600).returncode:
        raise AuditError("SCANNER_BOOTSTRAP_INSTALL_FAILED")
    if run(common + ["-r", lock], work, 600).returncode:
        raise AuditError("SCANNER_LOCKED_INSTALL_FAILED")
    auditor_site = auditor / "Lib" / "site-packages"
    if inventory(auditor_site) != expected:
        raise AuditError("SCANNER_INSTALLED_INVENTORY_MISMATCH")
    if run([py, "-m", "pip", "check"], work, 60).returncode:
        raise AuditError("SCANNER_PIP_CHECK_FAILED")
    print("SCANNER_LOCKED_INVENTORY=" + str(len(expected)), flush=True)
    print("SCANNER_LOCK_SHA256=PASS", flush=True)

    def scan(target, inventory_expected, output):
        result = run([py, "-m", "pip_audit", "--path", target, "--strict",
                      "--vulnerability-service", "pypi", "--format", "json",
                      "--progress-spinner", "off", "--output", output], work, 900)
        if not output.is_file():
            raise AuditError("PIP_AUDIT_NO_REPORT")
        return parse_pip_report(json.loads(output.read_text(encoding="utf-8")), inventory_expected, result.returncode)

    self_scan = scan(auditor_site, expected, work / "scanner-self.json")
    print("SCANNER_SELF_VULNERABILITY_STATUS=" + self_scan["status"], flush=True)
    print("SCANNER_SELF_PACKAGES_SCANNED=" + str(self_scan["packages_scanned"]), flush=True)
    if self_scan["status"] != "PASS":
        # CVE identifiers are public. Do not emit tool output or raw secret material.
        for finding in self_scan["findings"][:30]:
            print(json.dumps(finding, ensure_ascii=True))
        raise AuditError("SCANNER_SELF_AUDIT_REVIEW_REQUIRED")
    return scan(site_packages, installed, work / "dependency-report.json")


def copy_tracked_files(repo, snapshot):
    paths = git(repo, "ls-files", "-z").decode("utf-8").split("\0")
    paths = [name for name in paths if name]
    if not paths:
        raise AuditError("EMPTY_TRACKED_SNAPSHOT")
    for name in paths:
        source = repo / name
        if source.is_symlink() or not source.is_file() or not source.resolve().is_relative_to(repo):
            raise AuditError("UNSUPPORTED_TRACKED_PATH")
        target = snapshot / name
        if not target.resolve().is_relative_to(snapshot):
            raise AuditError("UNSAFE_SNAPSHOT_PATH")
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    return len(paths)


def scan_gitleaks(binary, work, repo, mode, report):
    # Explicit default rule set and empty ignore file; no repository allowlist.
    config = work / "scanner.toml"
    config.write_text("[extend]\nuseDefault = true\n", encoding="utf-8")
    ignore = work / ".gitleaksignore"
    ignore.write_text("", encoding="utf-8")
    args = [binary, mode, "--config", config, "--gitleaks-ignore-path", ignore,
            "--ignore-gitleaks-allow", "--redact=100", "--no-banner",
            "--exit-code", str(FINDINGS_EXIT), "--report-format", "json", "--report-path", report]
    if mode == "git":
        args.append("--log-opts=--all")
    args.append(repo)
    result = run(args, work, 900)
    log = (result.stdout + result.stderr).decode("utf-8", errors="replace").lower()
    # Known scanner limitation: some read errors can be logged without a failing exit.
    if re.search(r"skipping file|permission denied|could not read|failed to read|error reading", log):
        raise AuditError("GITLEAKS_READ_WARNING")
    if report.is_file():
        data = json.loads(report.read_text(encoding="utf-8"))
        if data is None and result.returncode == 0 and "no leaks found" in log:
            data = []
    elif result.returncode == 0 and "no leaks found" in log:
        data = []
    else:
        raise AuditError("GITLEAKS_NO_REPORT")
    return parse_gitleaks_report(data, result.returncode)


def outcome(func):
    try:
        return func()
    except AuditError as exc:
        return {"status": "INCOMPLETE", "reason": safe_text(exc), "findings": []}
    except (OSError, ValueError, TypeError, KeyError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile):
        # Do not print exception details from external tools or downloaded data.
        return {"status": "INCOMPLETE", "reason": "TOOL_OR_IO_ERROR", "findings": []}


def fixture_profile(source, line):
    """Fixed enum only. No source, literal, digest, line, or filename in output."""
    if type(line) is not int or line < 1 or len(source) > 1024 * 1024:
        return "unclassified"
    try:
        tree = ast.parse(source)
    except (SyntaxError, ValueError, TypeError):
        return "unclassified"
    in_test = any(isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))
                  and n.name.startswith("test_") and n.lineno <= line <= (n.end_lineno or n.lineno)
                  for n in ast.walk(tree))
    literals = [n.value for n in ast.walk(tree) if isinstance(n, ast.Constant)
                and isinstance(n.value, str) and n.lineno <= line <= (n.end_lineno or n.lineno)]
    if len(literals) != 1:
        return "multiple_or_no_literals"
    value = literals[0]
    labeled = re.match(r"(?i)^(?:synthetic|fixture|demo|test-only|dummy|placeholder|example)[-_ :]", value)
    repeated = len(value) >= 16 and len(set(value)) <= 2
    if labeled or repeated:
        return "fixture_shaped_literal_in_test" if in_test else "fixture_shaped_literal_outside_test_function"
    return "literal_not_proven_synthetic"


def historical_fixture_profile(repo, item):
    # Read only an exact historical Python test blob, bounded before retrieval.
    # Never echo raw source or the identifying metadata.
    path = item.get("file", "").replace("\\", "/")
    commit = item.get("commit", "")
    if (not re.fullmatch(r"tests/[A-Za-z0-9_/.-]+\.py", path)
            or ".." in path.split("/") or not re.fullmatch(r"[0-9a-f]{40}", commit)):
        return "unclassified"
    if item.get("rule") != "generic-api-key":
        return "other_rule_review_required"
    try:
        ref = commit + ":" + path
        size = int(git(repo, "cat-file", "-s", ref).decode("ascii").strip())
        if not 0 < size <= 1024 * 1024:
            return "unclassified"
        source = git(repo, "show", ref)
        if len(source) != size:
            return "unclassified"
        return fixture_profile(source, item.get("line"))
    except (AuditError, OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        return "unclassified"


def verified_checkout_head(repo):
    """Require an exact reviewed branch, clean worktree and complete history."""
    if (git(repo, "branch", "--show-current").decode().strip() not in EXPECTED_BRANCHES
            or git(repo, "status", "--porcelain")
            or git(repo, "rev-parse", "--is-shallow-repository").decode().strip() != "false"):
        raise AuditError("REPOSITORY_NOT_CLEAN_OR_SHALLOW")
    return git(repo, "rev-parse", "HEAD").decode().strip()


def main():
    repo = Path(__file__).resolve().parents[1]
    if platform.system() != "Windows" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise AuditError("WINDOWS_X64_REQUIRED")
    head = verified_checkout_head(repo)
    site_packages = Path(sysconfig.get_path("purelib")).resolve()
    if sys.prefix == sys.base_prefix or not site_packages.is_relative_to((repo / ".venv").resolve()):
        raise AuditError("USE_PROJECT_VENV")
    installed = inventory(site_packages)
    report_dir = Path(os.environ["LOCALAPPDATA"]) / "QualityRPA-AI" / "security-audits"
    report_dir.mkdir(parents=True, exist_ok=True)
    print("AUDIT_HEAD=" + head, flush=True)
    print("DEPENDENCY_INVENTORY=" + str(len(installed)), flush=True)

    with tempfile.TemporaryDirectory(prefix="qualityrpa-security-") as directory:
        work = Path(directory).resolve()
        print("AUDITING_DEPENDENCIES=RUNNING", flush=True)
        deps = outcome(lambda: audit_dependencies(work, site_packages, installed))
        print("DEPENDENCY_VULNERABILITY_AUDIT=" + deps["status"], flush=True)
        print("AUDITING_GIT_SECRETS=RUNNING", flush=True)
        try:
            binary = install_gitleaks(work)
            print("GITLEAKS_SHA256=PASS", flush=True)
            snapshot = work / "tracked"
            snapshot.mkdir()
            count = copy_tracked_files(repo, snapshot)
            current = outcome(lambda: scan_gitleaks(binary, work, snapshot, "dir", work / "snapshot.json"))
            current["tracked_files"] = count
            history = outcome(lambda: scan_gitleaks(binary, work, repo, "git", work / "history.json"))
        except (AuditError, OSError, ValueError, RuntimeError, subprocess.SubprocessError, zipfile.BadZipFile):
            current = {"status": "INCOMPLETE", "reason": "GITLEAKS_SETUP_OR_SNAPSHOT_FAILED", "findings": []}
            history = dict(current)

    unchanged = (inventory(site_packages) == installed and
                 not git(repo, "status", "--porcelain") and git(repo, "rev-parse", "HEAD").decode().strip() == head)
    evidence = {"head": head, "utc": datetime.now(timezone.utc).isoformat(),
                "pip_audit_version": PIP_AUDIT_VERSION, "gitleaks_version": GITLEAKS_VERSION,
                "dependency_audit": deps, "tracked_snapshot": current, "reachable_git_history": history,
                "project_unchanged": unchanged, "production_promotion": "BLOCKED"}
    stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S-%f")
    target = report_dir / f"security-audit-{stamp}.json"
    target.write_text(json.dumps(evidence, indent=2, ensure_ascii=True), encoding="utf-8")

    print("\n=== SECURITY AUDIT SUMMARY ===")
    for label, result in (("DEPENDENCIES", deps), ("TRACKED_SECRETS", current), ("GIT_HISTORY_SECRETS", history)):
        print(f"{label}={result['status']}")
        print(f"{label}_FINDINGS={len(result['findings'])}")
        if result.get("reason"):
            print(f"{label}_REASON={result['reason']}")
        # Public CI: secret finding paths/commit identifiers remain in the redacted local report only.
        if label == "DEPENDENCIES":
            for finding in result["findings"][:30]:
                print(json.dumps(finding, ensure_ascii=True))
    # Classify path scope without publishing location, commit, line or matched value.
    history_scope = {"test_path": 0, "non_test_path": 0, "unknown": 0}
    for item in history["findings"]:
        path = item.get("file", "").replace("\\", "/")
        if not path or path.startswith("/") or ".." in path.split("/"):
            history_scope["unknown"] += 1
        elif path.startswith("tests/"):
            history_scope["test_path"] += 1
        else:
            history_scope["non_test_path"] += 1
    print("HISTORY_SCOPE_JSON=" + json.dumps(history_scope, sort_keys=True))
    profiles = {}
    for item in history["findings"]:
        profile = historical_fixture_profile(repo, item)
        profiles[profile] = profiles.get(profile, 0) + 1
    print("HISTORY_FIXTURE_PROFILE_JSON=" + json.dumps(profiles, sort_keys=True))
    # Classification is diagnostic only; findings and scanner gate are unchanged.
    print("PROJECT_UNCHANGED=" + ("PASS" if unchanged else "FAIL"))
    print("REDACTED_REPORT=" + str(target))
    status = [deps["status"], current["status"], history["status"]]
    complete = unchanged and all(item == "PASS" for item in status)
    compact = scanner_evidence(head, installed, deps, current, history, unchanged)
    print("SCANNER_EVIDENCE_JSON=" + json.dumps(compact, sort_keys=True, separators=(",", ":")))
    print("SCANNER_GATE=" + ("PASS" if complete else "BLOCKED"))
    print("PRODUCTION_PROMOTION=BLOCKED")
    return 0 if complete else 3 if not unchanged or "INCOMPLETE" in status else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (AuditError, OSError, ValueError, KeyError, subprocess.SubprocessError):
        print("SCANNER_GATE=BLOCKED")
        print("AUDIT_STATUS=PRECHECK_OR_IO_FAILED")
        print("PRODUCTION_PROMOTION=BLOCKED")
        sys.exit(3)
