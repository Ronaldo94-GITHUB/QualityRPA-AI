import unittest
from unittest.mock import patch
from pathlib import Path
from scripts.local_security_audit import AuditError, repository_precheck

HEAD = b"1" * 40


class AuditBranchTests(unittest.TestCase):
    def check(self, branch, dirty=b"", shallow=b"false", head=HEAD):
        with patch("scripts.local_security_audit.git", side_effect=[
                branch.encode(), dirty, shallow, head]):
            return repository_precheck(Path("."))

    def test_exact_two_allowed_branches(self):
        for name in ("development/qualityrpa-v2", "integration/inna-qualityrpa-v1"):
            with self.subTest(name=name):
                self.assertEqual(self.check(name), (name, HEAD.decode()))

    def test_unrelated_or_detached_rejected(self):
        for name in ("main", "", "integration/inna-qualityrpa-v2", "feature/test"):
            with self.subTest(name=name), self.assertRaisesRegex(AuditError, "BRANCH_NOT_ALLOWED"):
                self.check(name)

    def test_dirty_shallow_and_invalid_head_rejected(self):
        for args in ({"dirty": b"M file"}, {"shallow": b"true"}, {"head": b"bad"}):
            with self.subTest(args=args), self.assertRaises(AuditError):
                self.check("integration/inna-qualityrpa-v1", **args)
