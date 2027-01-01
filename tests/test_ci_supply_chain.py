import tempfile
import subprocess
import unittest
from unittest.mock import patch
from pathlib import Path
from scripts.ci_supply_chain import (
    EvidenceError, inventory, requirements_from_text, scan_source, audit_repo, tracked_python_paths, canonical_source_sha256,
)


class Package:
    def __init__(self, name, version, requires=None, direct=False):
        self.metadata = {"Name": name}
        self.version = version
        self.requires = requires
        self.direct = direct

    def read_text(self, name):
        return "{}" if self.direct else None


HEAD = "a" * 40


class SupplyChainTest(unittest.TestCase):
    def test_scanner_allows_only_reviewed_branches(self):
        from scripts.local_security_audit import EXPECTED_BRANCHES, parse_gitleaks_report, FINDINGS_EXIT
        self.assertEqual(EXPECTED_BRANCHES, {
            "development/qualityrpa-v2", "development/qualityrpa-v3",
            "security/qualityrpa-ind27a-audit-integrity",
            "security/qualityrpa-ind31a-prep",
            "design/qualityrpa-ind32a-pilot",
            "lab/qualityrpa-b19d-audit",
            "lab/qualityrpa-b19e-reconciled",
        })
        result = parse_gitleaks_report([{"RuleID":"generic-api-key", "File":"tests/fixture.py"}], FINDINGS_EXIT)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")

    def test_scanner_checkout_accepts_exact_reconciled_branch(self):
        from scripts.local_security_audit import verified_checkout_head
        repo = Path(".")
        responses = [b"lab/qualityrpa-b19e-reconciled\n", b"", b"false\n", HEAD.encode()]
        with patch("scripts.local_security_audit.git", side_effect=responses) as git:
            self.assertEqual(verified_checkout_head(repo), HEAD)
            self.assertEqual(git.call_count, 4)

    def test_scanner_checkout_retains_negative_preconditions(self):
        from scripts.local_security_audit import AuditError, verified_checkout_head
        cases = {
            "unreviewed": [b"lab/unreviewed\n"],
            "prefix_collision": [b"lab/qualityrpa-b19e-reconciled-extra\n"],
            "detached": [b"\n"],
            "dirty": [b"lab/qualityrpa-b19e-reconciled\n", b" M app/demo.py\n"],
            "shallow": [b"lab/qualityrpa-b19e-reconciled\n", b"", b"true\n"],
        }
        for case, responses in cases.items():
            with self.subTest(case=case), patch("scripts.local_security_audit.git", side_effect=responses) as git:
                with self.assertRaisesRegex(AuditError, "REPOSITORY_NOT_CLEAN_OR_SHALLOW"):
                    verified_checkout_head(Path("."))
                self.assertEqual(git.call_count, len(responses))

    def test_historical_identity_fixture_is_not_exempted(self):
        from scripts.local_security_audit import parse_gitleaks_report, FINDINGS_EXIT
        marker = "synthetic-" + "redaction-marker"
        finding = {
            "RuleID": "generic-api-key",
            "File": "tests/test_identity_core.py",
            "StartLine": 21,
            "Commit": "a" * 40,
            "Secret": marker,
            "Match": marker,
        }
        result = parse_gitleaks_report([finding], FINDINGS_EXIT)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertEqual(result["findings"], [{
            "rule": "generic-api-key", "file": "tests/test_identity_core.py",
            "line": 21, "commit": "a" * 40,
        }])
        self.assertNotIn(marker, repr(result))

    def test_exact_requirements(self):
        self.assertEqual(requirements_from_text("# comment\nFoo_Bar==1.0\n"), {"foo-bar": "1.0"})

    def test_unpinned(self):
        with self.assertRaises(EvidenceError):
            requirements_from_text("foo>=1")

    def test_duplicate_requirements(self):
        with self.assertRaises(EvidenceError):
            requirements_from_text("foo-bar==1\nfoo_bar==1")

    def test_direct_url_rejected(self):
        with self.assertRaises(EvidenceError):
            requirements_from_text("foo @ https://example.invalid/foo")

    def test_inventory_graph(self):
        bom = inventory([Package("Foo", "1.0", ["bar>=2"]), Package("bar", "2.1")], {"foo": "1.0"}, HEAD)
        self.assertEqual(bom["bomFormat"], "CycloneDX")
        self.assertEqual(len(bom["components"]), 2)
        self.assertEqual(bom["dependencies"][0]["dependsOn"], ["pkg:pypi/foo@1.0"])
        graph = {row["ref"]:row["dependsOn"] for row in bom["dependencies"]}
        self.assertEqual(graph["pkg:pypi/foo@1.0"], ["pkg:pypi/bar@2.1"])

    def test_deterministic(self):
        a, b = Package("a", "1"), Package("b", "1")
        self.assertEqual(inventory([a,b], {"a":"1"}, HEAD), inventory([b,a], {"a":"1"}, HEAD))

    def test_duplicate_package(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo-bar","1"), Package("foo_bar","1")], {"foo-bar":"1"}, HEAD)

    def test_wrong_direct_version(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo","2")], {"foo":"1"}, HEAD)

    def test_missing_dependency(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo","1",["bar>=1"])], {"foo":"1"}, HEAD)

    def test_wrong_dependency_version(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo","1",["bar>=2"]), Package("bar","1")], {"foo":"1"}, HEAD)

    def test_optional_extra_excluded(self):
        bom = inventory([Package("foo","1",['bar; extra == "dev"'])], {"foo":"1"}, HEAD)
        self.assertEqual(bom["dependencies"][1]["dependsOn"], [])

    def test_direct_source_install(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo","1",direct=True)], {"foo":"1"}, HEAD)

    def test_reject_invalid_head(self):
        with self.assertRaises(EvidenceError):
            inventory([Package("foo","1")], {"foo":"1"}, "short")

    def test_ast_aliases(self):
        source = "import subprocess as sp\nfrom pickle import loads as unpack\nsp.run([], shell=True)\nunpack(b'')\n"
        self.assertEqual([x["rule"] for x in scan_source(source)], ["SUBPROCESS_SHELL","UNSAFE_DESERIALIZATION"])

    def test_ast_dynamic_and_tls(self):
        self.assertEqual([x["rule"] for x in scan_source("eval('1')\nfetch(verify=False)\n")],
                         ["DYNAMIC_CODE","TLS_VERIFY_DISABLED"])

    def test_ast_safe_calls_and_comments(self):
        self.assertEqual(scan_source("# eval('x')\nimport subprocess\nsubprocess.run([], shell=False)\nfetch(verify=True)"), [])

    def test_ast_invalid_source(self):
        with self.assertRaises(SyntaxError):
            scan_source("def (")

    def test_ast_no_source_exposure(self):
        self.assertEqual(scan_source("eval('private-marker')"), [{"rule":"DYNAMIC_CODE","line":1}])

    def test_canonical_python_line_endings(self):
        self.assertEqual(canonical_source_sha256("print(1)\r\n"), canonical_source_sha256("print(1)\n"))
        self.assertNotEqual(canonical_source_sha256("print(2)\n"), canonical_source_sha256("print(1)\n"))

    def test_index_modes_and_traversal(self):
        def entry(mode, path, stage="0"):
            return f"{mode} {'a'*40} {stage}\t{path}\0".encode()
        self.assertEqual(tracked_python_paths(entry("100644", "app/a.py")), ["app/a.py"])
        for mode, path, stage in [
            ("120000", "app/link.py", "0"),
            ("160000", "app/sub.py", "0"),
            ("100644", "app/../outside.py", "0"),
            ("100644", "app/a.py", "1"),
        ]:
            with self.subTest(mode=mode, path=path, stage=stage), self.assertRaises(EvidenceError):
                tracked_python_paths(entry(mode, path, stage))

    def test_real_git_scope_and_dirty_rejection(self):
        with tempfile.TemporaryDirectory() as temp:
            repo = Path(temp)
            def git(*args):
                subprocess.run(["git", *args], cwd=repo, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            git("init")
            (repo/"app").mkdir()
            (repo/"app"/"a.py").write_text("print(1)\n", encoding="utf-8")
            git("add", ".")
            git("-c","user.name=Fixture","-c","user.email=fixture@example.invalid","commit","-m","fixture")
            head, report = audit_repo(repo)
            self.assertEqual(len(head), 40)
            self.assertEqual(report["files_scanned"], 1)
            self.assertEqual(report["status"], "PASS")
            alias_head, alias_report = audit_repo(repo / "app" / "..")
            self.assertEqual((alias_head, alias_report), (head, report))
            with self.assertRaisesRegex(EvidenceError, "NOT_REPOSITORY_ROOT"):
                audit_repo(repo / "app")
            (repo/"app"/"a.py").write_text("eval('1')\n", encoding="utf-8")
            with self.assertRaises(EvidenceError):
                audit_repo(repo)


if __name__ == "__main__":
    unittest.main()
