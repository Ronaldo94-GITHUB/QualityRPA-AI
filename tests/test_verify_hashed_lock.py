import tempfile
import unittest
from pathlib import Path
from scripts.verify_hashed_lock import LockError, rows, validate, installed_matches, run

H="a"*64
K="b"*64
DIRECT="example-root==1.2.3\n"
CONSTRAINTS=DIRECT+"example-helper==2.0.0\npip==26.3.1\n"
BOOT=f"pip==26.3.1 --hash=sha256:{H}\n"
LOCK=f"example-root==1.2.3 --hash=sha256:{H}\nexample-helper==2.0.0 --hash=sha256:{K}\n"

class Package:
    def __init__(self,name,version,direct=False):
        self.metadata={"Name":name};self.version=version;self.direct=direct
    def read_text(self,name): return "{}" if self.direct else None

class LockTests(unittest.TestCase):
    def setUp(self): self.expected=validate(DIRECT,CONSTRAINTS,BOOT,LOCK)
    def test_complete_exact(self):
        self.assertEqual(self.expected,{"example-root":"1.2.3","example-helper":"2.0.0","pip":"26.3.1"})
    def test_multiple_distinct_hashes(self):
        self.assertEqual(len(rows(f"a==1.0 --hash=sha256:{H} --hash=sha256:{K}",hashed=True)["a"][1]),2)
    def test_missing_direct(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT,LOCK.splitlines()[1])
    def test_unknown_transitive(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT,LOCK+f"unknown==1.0 --hash=sha256:{H}")
    def test_wrong_version(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT,LOCK.replace("2.0.0","2.1.0"))
    def test_pip_not_in_runtime_lock(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT,LOCK+BOOT)
    def test_bootstrap_wrong_version(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT.replace("26.3.1","26.3.2"),LOCK)
    def test_duplicate_normalized(self):
        with self.assertRaises(LockError): validate(DIRECT,CONSTRAINTS,BOOT,LOCK+f"Example_Root==1.2.3 --hash=sha256:{K}")
    def test_no_hash(self):
        with self.assertRaises(LockError): rows("a==1.0",hashed=True)
    def test_wrong_hash_length(self):
        with self.assertRaises(LockError): rows("a==1.0 --hash=sha256:abcd",hashed=True)
    def test_duplicate_hash(self):
        with self.assertRaises(LockError): rows(f"a==1.0 --hash=sha256:{H} --hash=sha256:{H}",hashed=True)
    def test_non_exact(self):
        with self.assertRaises(LockError): rows(f"a>=1.0 --hash=sha256:{H}",hashed=True)
    def test_marker_or_extras_or_direct_url_rejected(self):
        for value in ("a[extra]==1.0","a==1.0;python_version=='3.12'","a @ https://example.invalid/a.whl","a==1.*"):
            with self.subTest(value=value),self.assertRaises(LockError): rows(value+" --hash=sha256:"+H,hashed=True)
    def test_index_options_denied(self):
        for s in ("--index-url https://example.invalid", "-r other.txt","--trusted-host example.invalid","--find-links wheelhouse"):
            with self.subTest(value=s),self.assertRaises(LockError): rows(LOCK+s,hashed=True)
    def test_empty_lock(self):
        with self.assertRaises(LockError): rows("# no reviewed hashes",hashed=True)
    def test_missing_file_blocks_before_install(self):
        with tempfile.TemporaryDirectory() as t:
            p=Path(t);(p/"ci").mkdir()
            for name,data in [("requirements.txt",DIRECT),("ci/constraints.txt",CONSTRAINTS),("ci/pip-bootstrap.txt",BOOT)]:
                (p/name).write_text(data)
            with self.assertRaises(FileNotFoundError): run(p,p/"missing.txt")
    def distributions(self):
        return [Package(k,v) for k,v in self.expected.items()]
    def test_exact_installed(self):
        self.assertEqual(installed_matches(self.expected,self.distributions()),3)
    def test_installed_unexpected(self):
        with self.assertRaises(LockError): installed_matches(self.expected,self.distributions()+[Package("extra","1.0")])
    def test_installed_missing(self):
        with self.assertRaises(LockError): installed_matches(self.expected,self.distributions()[:-1])
    def test_installed_wrong_version(self):
        d=self.distributions();d[0].version="9.9"
        with self.assertRaises(LockError): installed_matches(self.expected,d)
    def test_installed_duplicate(self):
        d=self.distributions()
        with self.assertRaises(LockError): installed_matches(self.expected,d+[d[0]])
    def test_direct_source_denied(self):
        d=self.distributions();d[0].direct=True
        with self.assertRaises(LockError): installed_matches(self.expected,d)
    def test_historical_secret_no_exemption(self):
        from scripts.local_security_audit import parse_gitleaks_report,FINDINGS_EXIT
        self.assertEqual(parse_gitleaks_report([{"RuleID":"synthetic-history"}],FINDINGS_EXIT)["status"],"REVIEW_REQUIRED")

if __name__=="__main__":unittest.main(verbosity=2)
