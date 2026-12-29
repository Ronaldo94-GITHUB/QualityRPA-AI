"""Read-only, bounded Python inventory and targeted AST policy scan."""
import ast
import hashlib
import importlib.metadata as metadata
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
import sysconfig
from urllib.parse import quote

from packaging.requirements import Requirement
from packaging.utils import canonicalize_name
from packaging.version import Version

MAX_FILES = 3000
MAX_SOURCE = 2 * 1024 * 1024
MAX_PACKAGES = 1500
SHA = re.compile(r"[0-9a-f]{40}")
NAME = re.compile(r"[a-z0-9][a-z0-9-]{0,119}")


class EvidenceError(ValueError):
    pass


def package_name(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,119}", value):
        raise EvidenceError("INVALID_PACKAGE_NAME")
    name = canonicalize_name(value)
    if not NAME.fullmatch(name):
        raise EvidenceError("INVALID_PACKAGE_NAME")
    return name


def package_version(value):
    if not isinstance(value, str) or len(value) > 100:
        raise EvidenceError("INVALID_PACKAGE_VERSION")
    return str(Version(value))


def requirements_from_text(text):
    requirements = {}
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        req = Requirement(line)
        name = package_name(req.name)
        parts = list(req.specifier)
        if name in requirements or req.url or req.marker or req.extras or len(parts) != 1 or parts[0].operator != "==" or "*" in parts[0].version:
            raise EvidenceError("DIRECT_REQUIREMENT_NOT_EXACT")
        requirements[name] = package_version(parts[0].version)
    if not requirements:
        raise EvidenceError("DIRECT_REQUIREMENTS_EMPTY")
    return requirements


def inventory(distributions, direct, head):
    if not isinstance(head, str) or not SHA.fullmatch(head):
        raise EvidenceError("INVALID_HEAD")
    installed = {}
    for dist in distributions:
        if len(installed) >= MAX_PACKAGES:
            raise EvidenceError("INVENTORY_LIMIT")
        name, version = package_name(dist.metadata["Name"]), package_version(dist.version)
        if name in installed:
            raise EvidenceError("DUPLICATE_PACKAGE")
        # Reject local/VCS/direct-source installs without exposing metadata URLs.
        if dist.read_text("direct_url.json") is not None:
            raise EvidenceError("DIRECT_SOURCE_INSTALL")
        edges = set()
        requires = dist.requires or []
        if len(requires) > MAX_PACKAGES:
            raise EvidenceError("DEPENDENCY_LIMIT")
        for raw in requires:
            req = Requirement(raw)
            if req.url:
                raise EvidenceError("DIRECT_SOURCE_DEPENDENCY")
            if not req.marker or req.marker.evaluate({"extra": ""}):
                edges.add((package_name(req.name), str(req.specifier)))
        installed[name] = (version, edges)
    if not installed or not direct:
        raise EvidenceError("EMPTY_INVENTORY")
    for name, expected in direct.items():
        if name not in installed or installed[name][0] != expected:
            raise EvidenceError("DIRECT_VERSION_MISMATCH")
    from packaging.specifiers import SpecifierSet
    for _, edges in installed.values():
        for name, spec in edges:
            if name not in installed or not SpecifierSet(spec).contains(installed[name][0], prereleases=True):
                raise EvidenceError("ACTIVE_DEPENDENCY_MISMATCH")
    refs = {name: "pkg:pypi/" + name + "@" + quote(version, safe="") for name, (version, _) in installed.items()}
    root = "qualityrpa-ai@" + head
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
        "metadata": {"component": {"type": "application", "bom-ref": root, "name": "QualityRPA-AI", "version": head}},
        "components": [{"type": "library", "bom-ref": refs[name], "name": name,
                        "version": installed[name][0], "purl": refs[name]} for name in sorted(installed)],
        "dependencies": [{"ref": root, "dependsOn": sorted(refs[n] for n in direct)}] +
                        [{"ref": refs[name], "dependsOn": sorted({refs[n] for n, _ in installed[name][1]})}
                         for name in sorted(installed)],
    }


def dotted(node):
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        base = dotted(node.value)
        return base + "." + node.attr if base else ""
    return ""


def scan_source(source):
    tree = ast.parse(source)
    aliases = {}
    # Conservative alias resolution; lexical shadows/rebinding are not modeled.
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for item in node.names:
                if item.asname:
                    aliases[item.asname] = item.name
        elif isinstance(node, ast.ImportFrom) and node.module and not node.level:
            for item in node.names:
                if item.name != "*":
                    aliases[item.asname or item.name] = node.module + "." + item.name
    findings = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        raw = dotted(node.func)
        first, _, tail = raw.partition(".")
        name = aliases.get(first, first) + ("." + tail if tail else "")
        rule = None
        if name in {"eval", "exec", "builtins.eval", "builtins.exec"}:
            rule = "DYNAMIC_CODE"
        elif name in {"pickle.load", "pickle.loads", "dill.load", "dill.loads", "marshal.loads"}:
            rule = "UNSAFE_DESERIALIZATION"
        elif name in {"os.system", "os.popen"}:
            rule = "SHELL_EXECUTION"
        elif name == "ssl._create_unverified_context":
            rule = "TLS_UNVERIFIED_CONTEXT"
        elif name.startswith("subprocess.") and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords):
            rule = "SUBPROCESS_SHELL"
        elif any(k.arg == "verify" and isinstance(k.value, ast.Constant) and k.value.value is False for k in node.keywords):
            rule = "TLS_VERIFY_DISABLED"
        if rule:
            findings.append({"rule": rule, "line": node.lineno})
    return sorted(findings, key=lambda f: (f["line"], f["rule"]))


def git(repo, *args):
    result = subprocess.run(["git", *args], cwd=repo, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                            timeout=30, check=False)
    if result.returncode:
        raise EvidenceError("GIT_FAILED")
    return result.stdout


def canonical_source_sha256(source):
    return hashlib.sha256(source.replace("\r\n", "\n").replace("\r", "\n").encode("utf-8")).hexdigest()


def tracked_python_paths(raw):
    entries = []
    for row in raw.decode("utf-8").split("\0"):
        if not row:
            continue
        info, sep, relative = row.partition("\t")
        if not sep:
            raise EvidenceError("INVALID_INDEX_ENTRY")
        if not relative.endswith(".py"):
            continue
        fields = info.split(" ")
        if (len(fields) != 3 or fields[0] not in {"100644", "100755"}
                or not SHA.fullmatch(fields[1]) or fields[2] != "0"):
            raise EvidenceError("UNSUPPORTED_INDEX_MODE")
        parts = relative.split("/")
        if (not re.fullmatch(r"(app|scripts)/[A-Za-z0-9_./-]+\.py", relative)
                or any(part in {"", ".", ".."} for part in parts)
                or str(PurePosixPath(relative)) != relative):
            raise EvidenceError("UNSAFE_SOURCE_PATH")
        entries.append(relative)
    if not entries or len(entries) > MAX_FILES or len(set(entries)) != len(entries):
        raise EvidenceError("INVALID_SCAN_SCOPE")
    return sorted(entries)


def audit_repo(repo):
    # Windows temporary directories may use an 8.3 alias. Compare canonical
    # root and canonical children, while preserving index/type/path checks.
    repo = Path(repo).resolve(strict=True)
    top = Path(git(repo, "rev-parse", "--show-toplevel").decode("utf-8").strip()).resolve(strict=True)
    if repo != top:
        raise EvidenceError("NOT_REPOSITORY_ROOT")
    head = git(repo, "rev-parse", "HEAD").decode("ascii").strip()
    if not SHA.fullmatch(head) or git(repo, "status", "--porcelain"):
        raise EvidenceError("DIRTY_OR_INVALID_REPOSITORY")
    paths = tracked_python_paths(git(repo, "ls-files", "--stage", "-z", "--", "app", "scripts"))
    findings = []
    manifest = []
    for relative in paths:
        path = repo / relative
        if not path.resolve(strict=True).is_relative_to(repo) or not path.is_file():
            raise EvidenceError("UNSAFE_SOURCE_PATH")
        current = repo
        for part in PurePosixPath(relative).parts:
            current = current / part
            if current.is_symlink() or current.is_junction():
                raise EvidenceError("UNSAFE_SOURCE_PATH")
        if path.stat().st_size > MAX_SOURCE:
            raise EvidenceError("SOURCE_LIMIT")
        data = path.read_bytes()
        if len(data) > MAX_SOURCE:
            raise EvidenceError("SOURCE_LIMIT")
        source = data.decode("utf-8-sig")
        for finding in scan_source(source):
            findings.append({"file": relative, **finding})
        manifest.append({"file": relative, "sha256": hashlib.sha256(data).hexdigest(),
                         "python_source_sha256": canonical_source_sha256(source)})
    if git(repo, "status", "--porcelain") or git(repo, "rev-parse", "HEAD").decode("ascii").strip() != head:
        raise EvidenceError("REPOSITORY_CHANGED")
    return head, {"head": head, "status": "REVIEW_REQUIRED" if findings else "PASS", "files_scanned": len(paths),
                  "findings": findings, "source_manifest": manifest,
                  "scope": "tracked Python app/scripts; targeted AST literals only"}


def main():
    repo = Path(__file__).resolve().parents[1]
    site = Path(sysconfig.get_path("purelib")).resolve()
    if sys.prefix == sys.base_prefix or not site.is_relative_to((repo / ".venv").resolve()):
        raise EvidenceError("USE_PROJECT_VENV")
    head, static = audit_repo(repo)
    direct = requirements_from_text((repo / "requirements.txt").read_text(encoding="utf-8"))
    bom = inventory(metadata.distributions(path=[str(site)]), direct, head)
    if git(repo, "status", "--porcelain") or git(repo, "rev-parse", "HEAD").decode("ascii").strip() != head:
        raise EvidenceError("REPOSITORY_CHANGED")
    # Sanitized, machine-readable CI evidence; no environment values, source lines or URLs.
    print("SBOM_JSON=" + json.dumps(bom, sort_keys=True, separators=(",", ":")))
    print("STATIC_ANALYSIS_JSON=" + json.dumps(static, sort_keys=True, separators=(",", ":")))
    print("SBOM_COMPONENTS=" + str(len(bom["components"])))
    print("TARGETED_AST_STATUS=" + static["status"])
    print("PRODUCTION_PROMOTION=BLOCKED")
    return 0 if static["status"] == "PASS" else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (ValueError, OSError, TypeError, KeyError, SyntaxError, subprocess.SubprocessError):
        print("SUPPLY_CHAIN_EVIDENCE=INCOMPLETE")
        print("PRODUCTION_PROMOTION=BLOCKED")
        sys.exit(3)
