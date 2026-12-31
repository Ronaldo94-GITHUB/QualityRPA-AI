import shutil
import tempfile
import unittest
from pathlib import Path
from scripts.local_security_audit import AuditError, scanner_lock_inventory

ROOT=Path(__file__).resolve().parents[1]

class Tests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        for name in ("ci/locks/scanner-windows-x64-py312.txt","ci/pip-bootstrap.txt"):
            p=self.root/name
            p.parent.mkdir(parents=True,exist_ok=True)
            shutil.copyfile(ROOT/name,p)
    def test_real_reviewed_lock(self):
        _,_,expected=scanner_lock_inventory(self.root)
        self.assertEqual(len(expected),29)
        self.assertEqual(expected["pip"],"26.3.1")
        self.assertEqual(expected["pip-audit"],"2.10.1")
    def test_scanner_lock_drift(self):
        with (self.root/"ci/locks/scanner-windows-x64-py312.txt").open("ab") as f:
            f.write(b"\n")
        with self.assertRaisesRegex(AuditError,"LOCK_DRIFT"):
            scanner_lock_inventory(self.root)
    def test_bootstrap_drift(self):
        with (self.root/"ci/pip-bootstrap.txt").open("ab") as f:
            f.write(b"\n")
        with self.assertRaisesRegex(AuditError,"LOCK_DRIFT"):
            scanner_lock_inventory(self.root)
    def test_missing_lock(self):
        (self.root/"ci/locks/scanner-windows-x64-py312.txt").unlink()
        with self.assertRaises(OSError):
            scanner_lock_inventory(self.root)

if __name__=="__main__":unittest.main()
