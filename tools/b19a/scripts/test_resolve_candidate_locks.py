import json
from pathlib import Path
import os
import tempfile
import unittest
from unittest.mock import patch
import zipfile
import resolve_candidate_locks as r

class Tests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root=Path(self.tmp.name)
        self.path=self.root/"demo-1.0-py3-none-any.whl"
        self.inputs=("demo==1.0","demo==1.0\npip==26.3.1","pip==26.3.1 --hash=sha256:"+"a"*64)
        self.wheel()
    def wheel(self, name="demo",version="1.0", duplicate=False):
        with zipfile.ZipFile(self.path,"w") as z:
            z.writestr("demo-1.0.dist-info/METADATA",f"Name: {name}\nVersion: {version}\n")
            if duplicate: z.writestr("other.dist-info/METADATA","Name: other\nVersion: 1.0\n")
    def meta(self,*args):
        return {"info":{"name":"demo","version":"1.0"},"urls":[{"filename":self.path.name,"yanked":False,"packagetype":"bdist_wheel","digests":{"sha256":r.digest(self.path)},"size":self.path.stat().st_size}]}
    def test_baseline(self):
        self.assertEqual(len(r.baseline()),3)
    def test_baseline_missing(self):
        with self.assertRaises(OSError): r.baseline(self.root)
    def test_candidate(self):
        lock, items=r.lock_from_wheels(self.root,self.inputs,self.meta)
        self.assertIn(r.digest(self.path),lock)
        self.assertEqual(len(items),1)
    def test_yanked(self):
        m=self.meta(); m["urls"][0]["yanked"]=True
        with self.assertRaisesRegex(ValueError,"YANKED"): r.verify_published(self.path,"demo","1.0",m)
    def test_wrong_digest(self):
        m=self.meta(); m["urls"][0]["digests"]["sha256"]="0"*64
        with self.assertRaisesRegex(ValueError,"DIGEST"): r.verify_published(self.path,"demo","1.0",m)
    def test_wrong_size(self):
        m=self.meta(); m["urls"][0]["size"]+=1
        with self.assertRaisesRegex(ValueError,"SIZE"): r.verify_published(self.path,"demo","1.0",m)
    def test_wrong_release(self):
        m=self.meta(); m["info"]["name"]="unknown"
        with self.assertRaisesRegex(ValueError,"RELEASE"): r.verify_published(self.path,"demo","1.0",m)
    def test_missing_file(self):
        m=self.meta(); m["urls"]=[]
        with self.assertRaisesRegex(ValueError,"NOT_UNIQUE"): r.verify_published(self.path,"demo","1.0",m)
    def test_wrong_identity(self):
        self.wheel(name="other")
        with self.assertRaisesRegex(ValueError,"FILENAME"): r.wheel_identity(self.path)
    def test_duplicate_metadata(self):
        self.wheel(duplicate=True)
        with self.assertRaisesRegex(ValueError,"METADATA"): r.wheel_identity(self.path)
    def test_unexpected_version(self):
        with self.assertRaisesRegex(ValueError,"UNEXPECTED"): r.lock_from_wheels(self.root,("demo==2.0","demo==2.0",self.inputs[2]),self.meta)
    def test_missing_direct(self):
        inputs=("other==1.0",self.inputs[1],self.inputs[2])
        with self.assertRaisesRegex(ValueError,"COVERAGE"): r.lock_from_wheels(self.root,inputs,self.meta)
    def test_non_wheel(self):
        (self.root/"other.tar.gz").write_text("not wheel")
        with self.assertRaisesRegex(ValueError,"NOT_REGULAR"): r.lock_from_wheels(self.root,self.inputs,self.meta)
    def test_native_version_gate(self):
        with patch.object(r.sys,"version_info",(3,12,16)):
            with self.assertRaisesRegex(ValueError,"3_12_10"): r.native_target()
    def test_native_windows(self):
        with patch.object(r.sys,"version_info",(3,12,10)),patch.object(r.sys,"platform","win32"),patch.object(r.platform,"machine",return_value="AMD64"):
            self.assertEqual(r.native_target(),"windows-x64-py312")
    def test_native_linux(self):
        with patch.object(r.sys,"version_info",(3,12,10)),patch.object(r.sys,"platform","linux"),patch.object(r.platform,"machine",return_value="x86_64"),patch.object(r.platform,"freedesktop_os_release",return_value={"ID":"ubuntu","VERSION_ID":"24.04"}):
            self.assertEqual(r.native_target(),"linux-x64-py312")
    def test_wrong_architecture(self):
        with patch.object(r.sys,"version_info",(3,12,10)),patch.object(r.platform,"machine",return_value="aarch64"):
            with self.assertRaisesRegex(ValueError,"X64"): r.native_target()
    def test_env_scrub(self):
        with patch.dict(os.environ,{"PIP_EXTRA_INDEX_URL":"bad","PYTHONPATH":"bad"}):
            env=r.pip_env()
            self.assertNotIn("PIP_EXTRA_INDEX_URL",env)
            self.assertNotIn("PYTHONPATH",env)
            self.assertEqual(env["PIP_CONFIG_FILE"],os.devnull)
    def test_failure_never_publishes_lock(self):
        out=self.root/"evidence"
        with patch.object(r,"native_target",return_value="windows-x64-py312"),patch.object(r.venv.EnvBuilder,"create",side_effect=RuntimeError("fixture failure")):
            report=r.run(out)
        self.assertEqual(report["status"],"BLOCKED")
        self.assertEqual(list(out.glob("*.txt")),[])
        self.assertEqual(json.loads((out/"report.json").read_text())["production_gate"],"BLOCKED")

if __name__=="__main__": unittest.main()
