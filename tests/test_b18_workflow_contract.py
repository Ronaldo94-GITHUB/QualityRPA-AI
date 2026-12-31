import re
import unittest
from pathlib import Path

ROOT=Path(__file__).resolve().parents[1]
class WorkflowTests(unittest.TestCase):
    def setUp(self):
        self.linux=(ROOT/".github/workflows/qualityrpa-ind32-local.yml").read_text()
        self.windows=(ROOT/".github/workflows/qualityrpa-ind34-b18-supply-chain.yml").read_text()
    def test_both_runtime_installs_require_hashes(self):
        for wf in (self.linux,self.windows):
            installs=[line for line in wf.splitlines() if " -m pip " in line and " install " in line]
            self.assertEqual(len(installs),2)
            for line in installs:
                self.assertIn("--require-hashes",line);self.assertIn("--only-binary=:all:",line)
    def test_lock_checked_before_install(self):
        for wf in (self.linux,self.windows):
            self.assertLess(wf.index("-m scripts.verify_hashed_lock"),wf.index("-m pip --isolated install"))
    def test_installed_inventory_and_pip_check(self):
        for wf in (self.linux,self.windows):
            self.assertIn(" --installed",wf);self.assertIn("-m pip check",wf)
            self.assertIn("-m scripts.ci_supply_chain",wf)
    def test_windows_history_scanner_bound_to_branch(self):
        self.assertIn("design/qualityrpa-ind32a-pilot",self.windows)
        self.assertIn("fetch-depth: 0",self.windows)
        self.assertIn("-m scripts.local_security_audit",self.windows)
    def test_permissions_and_pinned_actions(self):
        for wf in (self.linux,self.windows):
            self.assertIn("contents: read",wf);self.assertNotIn("contents: write",wf)
            self.assertNotIn("continue-on-error",wf)
            for ref in re.findall(r"uses:\s*[^@\s]+@(\S+)",wf):
                self.assertRegex(ref,r"^[0-9a-f]{40}$")
    def test_existing_names_preserved(self):
        for name in ("IND32 synthetic PostgreSQL quality storage","IND32 authenticated synthetic review","Create disposable environment and install pinned dependencies","Disposable versioned administrative custody recovery and emergency freeze"):
            self.assertIn(name,self.linux)
    def test_no_release_commands(self):
        for wf in (self.linux,self.windows):
            self.assertIn("PRODUCTION_PROMOTION=BLOCKED",wf)
            self.assertIn("STAGING_DEPLOYMENT=BLOCKED",wf)
            self.assertNotIn("git push",wf)

if __name__=="__main__":unittest.main(verbosity=2)
