"""Offline tests for audit result classification and redacted reporting."""
import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from scripts.local_security_audit import (
    AuditError, FINDINGS_EXIT, GITLEAKS_SIZE, parse_gitleaks_report,
    parse_pip_report, outcome, verify_archive, child_env,
)


def dependency(vulns=None):
    return {"dependencies": [{"name": "Example_Package", "version": "1.2.3",
                              "vulns": [] if vulns is None else vulns}]}


class AuditReportingTests(unittest.TestCase):
    inventory = {"example-package": "1.2.3"}

    def test_complete_clean_dependency_scan(self):
        result = parse_pip_report(dependency(), self.inventory, 0)
        self.assertEqual(result, {"status": "PASS", "packages_scanned": 1, "findings": []})

    def test_vulnerability_is_not_pass(self):
        result = parse_pip_report(dependency([
            {"id": "SYNTHETIC-001", "fix_versions": ["1.2.4"], "description": "not in report"}
        ]), self.inventory, 1)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertEqual(result["findings"], [{"package": "Example_Package", "version": "1.2.3",
                                               "id": "SYNTHETIC-001", "fix_versions": ["1.2.4"]}])

    def test_missing_skipped_or_wrong_versions_fail_closed(self):
        for data in ({"dependencies": []},
                     {"dependencies": [{"name": "Example_Package", "skip_reason": "unknown"}]},
                     {"dependencies": [{"name": "Example_Package", "version": "1.2.4", "vulns": []}]}):
            with self.subTest(data=data), self.assertRaises(AuditError):
                parse_pip_report(data, self.inventory, 0)

    def test_dependency_tool_errors_and_exit_mismatch(self):
        for exit_code in (1, 2):
            with self.subTest(exit_code=exit_code), self.assertRaises(AuditError):
                parse_pip_report(dependency(), self.inventory, exit_code)

    def test_secret_report_redacts_raw_fields(self):
        result = parse_gitleaks_report([{
            "RuleID": "synthetic-rule", "File": "demo.py", "StartLine": 5, "Commit": "abcd",
            "Secret": "SYNTHETIC_PRIVATE_VALUE", "Match": "SYNTHETIC_PRIVATE_VALUE",
            "Message": "SYNTHETIC_PRIVATE_VALUE", "Email": "SYNTHETIC_PRIVATE_VALUE",
        }], FINDINGS_EXIT)
        self.assertEqual(result["status"], "REVIEW_REQUIRED")
        self.assertEqual(result["findings"], [{"rule": "synthetic-rule", "file": "demo.py",
                                               "line": 5, "commit": "abcd"}])
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE", str(result))

    def test_clean_secret_scan_and_invalid_reports(self):
        self.assertEqual(parse_gitleaks_report([], 0)["status"], "PASS")
        for data, code in ((None, 0), ([], FINDINGS_EXIT), ([], 1),
                           ([{"RuleID": "synthetic"}], 0)):
            with self.subTest(code=code), self.assertRaises(AuditError):
                parse_gitleaks_report(data, code)

    def test_download_size_and_digest_are_checked(self):
        with TemporaryDirectory() as tmp:
            path = Path(tmp) / "scanner.zip"
            path.write_bytes(b"not a valid archive")
            with self.assertRaisesRegex(AuditError, "GITLEAKS_SIZE_MISMATCH"):
                verify_archive(path)
            with patch("scripts.local_security_audit.GITLEAKS_SIZE", path.stat().st_size):
                with self.assertRaisesRegex(AuditError, "GITLEAKS_SHA256_MISMATCH"):
                    verify_archive(path)

    def test_tool_exception_not_leaked_and_gate_incomplete(self):
        def error():
            raise OSError("SYNTHETIC_PRIVATE_VALUE")
        result = outcome(error)
        self.assertEqual(result["status"], "INCOMPLETE")
        self.assertNotIn("SYNTHETIC_PRIVATE_VALUE", str(result))


    def test_scanner_environment_excludes_credentials(self):
        with patch.dict(os.environ, {"PATH": "example-path",
                                     "QUALITYRPA_INTEGRATION_KEY": "SYNTHETIC",
                                     "GITHUB_TOKEN": "SYNTHETIC",
                                     "PIP_INDEX_URL": "SYNTHETIC",
                                     "PYTHONPATH": "SYNTHETIC"}, clear=True):
            self.assertEqual(child_env(), {"PATH": "example-path"})
