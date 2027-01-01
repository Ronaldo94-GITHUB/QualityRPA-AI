"""B19-H keeps all five lab pipelines explicitly scoped and fail closed."""
import ast
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
BRANCH = "lab/qualityrpa-b19h-consolidated-ci"
WORKFLOWS = [
    ".github/workflows/qualityrpa-b19b-linux-server.yml",
    ".github/workflows/qualityrpa-ind32-local.yml",
    ".github/workflows/qualityrpa-b19d-audit.yml",
    ".github/workflows/qualityrpa-b19f-browser-ci.yml",
    ".github/workflows/qualityrpa-b19g-identity-browser-ci.yml"
]
AUDIT = "scripts/local_security_audit.py"


class ConsolidatedWorkflowTests(unittest.TestCase):
    def test_exact_branch_in_every_push_filter(self):
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                workflow = (ROOT / name).read_text(encoding="utf-8")
                header = workflow.split("permissions:", 1)[0]
                self.assertEqual(header.count("      - " + BRANCH + "\n"), 1)
                self.assertIn("  push:\n    branches:\n", header)
                self.assertNotIn("workflow_dispatch:", header)
                self.assertNotIn("pull_request_target:", header)

    def test_read_only_pinned_workflows(self):
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                workflow = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn("contents: read", workflow)
                self.assertNotIn("contents: write", workflow)
                self.assertNotIn("continue-on-error", workflow)
                self.assertNotIn("git push", workflow)
                self.assertIn("persist-credentials: false", workflow)
                refs = re.findall(r"uses:\s*[^@\s]+@(\S+)", workflow)
                self.assertTrue(refs)
                for ref in refs:
                    self.assertRegex(ref, r"^[0-9a-f]{40}$")

    def test_release_gates_remain_blocked(self):
        for name in WORKFLOWS:
            with self.subTest(workflow=name):
                workflow = (ROOT / name).read_text(encoding="utf-8")
                self.assertIn("STAGING_DEPLOYMENT=BLOCKED", workflow)
                self.assertIn("PRODUCTION_PROMOTION=BLOCKED", workflow)

    def test_scanner_branch_and_full_history(self):
        source = ast.parse((ROOT / AUDIT).read_text(encoding="utf-8"))
        matches = [node.value for node in source.body if isinstance(node, ast.Assign)
                   and any(isinstance(t, ast.Name) and t.id == "EXPECTED_BRANCHES"
                           for t in node.targets)]
        self.assertEqual(len(matches), 1)
        branches = ast.literal_eval(matches[0])
        self.assertIn(BRANCH, branches)
        self.assertIn("lab/qualityrpa-b19e-reconciled", branches)
        self.assertTrue(all("*" not in branch for branch in branches))
        scanner = (ROOT / WORKFLOWS[2]).read_text(encoding="utf-8")
        self.assertIn("fetch-depth: 0", scanner)
        self.assertIn("-m scripts.local_security_audit", scanner)

    def test_expected_lab_jobs_retained(self):
        expected = [
            ("regression:", "windows-client-fixtures:", "postgres-rls:"),
            ("quality-storage:", "quality-identity:"),
            ("security-windows:",),
            ("browser-lab:", "scripts.portal_real_browser_cdp"),
            ("browser-lab:", "scripts.identity_real_browser_cdp"),
        ]
        for name, markers in zip(WORKFLOWS, expected):
            with self.subTest(workflow=name):
                source = (ROOT / name).read_text(encoding="utf-8")
                for marker in markers:
                    self.assertIn(marker, source)


if __name__ == "__main__":
    unittest.main()
