"""Read-only local audit of the project venv and available Git history."""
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

PIP_AUDIT_VERSION = "2.10.1"
GITLEAKS_VERSION = "8.30.1"
GITLEAKS_ARCHIVE = "gitleaks_8.30.1_windows_x64.zip"
GITLEAKS_SIZE = 8438883
GITLEAKS_SHA256 = "d29144deff3a68aa93ced33dddf84b7fdc26070add4aa0f4513094c8332afc4e"
GITLEAKS_URL = (
    "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/" + GITLEAKS_ARCHIVE
)
FINDINGS_EXIT = 7
EXPECTED_BRANCHES = {
    "development/qualityrpa-v2", "development/qualityrpa-v3",
    "security/qualityrpa-ind27a-audit-integrity", "security/qualityrpa-ind31a-prep",
    "design/qualityrpa-ind32a-pilot",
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


def audit_dependencies(work, site_packages, installed):
    auditor = work / "audit-venv"
    venv.EnvBuilder(with_pip=True).create(auditor)
    py = auditor / "Scripts" / "python.exe"
    install = run([py, "-m", "pip", "--isolated", "install", "--disable-pip-version-check",
                   "--index-url", "https://pypi.org/simple", "pip-audit==" + PIP_AUDIT_VERSION],
                  work, 600)
    if install.returncode:
        raise AuditError("PIP_AUDIT_INSTALL_FAILED")
    report = work / "dependency-report.json"
    result = run([py, "-m", "pip_audit", "--path", site_packages, "--strict",
                  "--vulnerability-service", "pypi", "--format", "json",
                  "--progress-spinner", "off", "--output", report], work, 900)
    if not report.is_file():
        raise AuditError("PIP_AUDIT_NO_REPORT")
    return parse_pip_report(json.loads(report.read_text(encoding="utf-8")), installed, result.returncode)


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


def main():
    repo = Path(__file__).resolve().parents[1]
    if platform.system() != "Windows" or platform.machine().lower() not in {"amd64", "x86_64"}:
        raise AuditError("WINDOWS_X64_REQUIRED")
    if (git(repo, "branch", "--show-current").decode().strip() not in EXPECTED_BRANCHES
            or git(repo, "status", "--porcelain")
            or git(repo, "rev-parse", "--is-shallow-repository").decode().strip() != "false"):
        raise AuditError("REPOSITORY_NOT_CLEAN_OR_SHALLOW")
    head = git(repo, "rev-parse", "HEAD").decode().strip()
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
        for finding in result["findings"][:30]:
            print(json.dumps(finding, ensure_ascii=True))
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
