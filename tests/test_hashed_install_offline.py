"""Real pip in temporary venv, local fabricated wheels only; no external fetch."""
import base64
import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
import venv
import zipfile

def wheel(root,name,version,requires=()):
    dist=name.replace("-","_")
    prefix=f"{dist}-{version}.dist-info"
    metadata=f"Metadata-Version: 2.1\nName: {name}\nVersion: {version}\n"+"".join(f"Requires-Dist: {r}\n" for r in requires)
    data={f"{dist}/__init__.py":b"MARKER = 'synthetic fixture only'\n",prefix+"/METADATA":metadata.encode(),
          prefix+"/WHEEL":b"Wheel-Version: 1.0\nGenerator: qualityrpa-synthetic\nRoot-Is-Purelib: true\nTag: py3-none-any\n"}
    record=[]
    for n,b in data.items():
        h=base64.urlsafe_b64encode(hashlib.sha256(b).digest()).decode().rstrip("=")
        record.append(f"{n},sha256={h},{len(b)}")
    record.append(prefix+"/RECORD,,")
    data[prefix+"/RECORD"]=("\n".join(record)+"\n").encode()
    p=root/f"{dist}-{version}-py3-none-any.whl"
    with zipfile.ZipFile(p,"w") as z:
        for n,b in data.items(): z.writestr(n,b)
    return p

def pin(name,version,path):
    return f"{name}=={version} --hash=sha256:{hashlib.sha256(path.read_bytes()).hexdigest()}\n"

class OfflineInstallTests(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory();self.addCleanup(t.cleanup);self.root=Path(t.name)
        self.wheels=self.root/"wheels";self.wheels.mkdir()
        self.helper=wheel(self.wheels,"qualityrpa-fixture-helper","1.0.0")
        self.main=wheel(self.wheels,"qualityrpa-fixture-root","1.0.0",("qualityrpa-fixture-helper==1.0.0",))
        self.lock=self.root/"lock.txt"
        self.main_line=pin("qualityrpa-fixture-root","1.0.0",self.main)
        self.helper_line=pin("qualityrpa-fixture-helper","1.0.0",self.helper)
        self.lock.write_text(self.main_line+self.helper_line)
        envdir=self.root/"venv";venv.EnvBuilder(with_pip=False).create(envdir)
        self.python=envdir/("Scripts/python.exe" if os.name=="nt" else "bin/python")
        self.env={k:v for k,v in os.environ.items() if k.upper() in {"SYSTEMROOT","WINDIR","PATH","TMP","TEMP","TMPDIR","LANG","LC_ALL","HOME","USERPROFILE"}}
        self.env["PIP_CONFIG_FILE"]=os.devnull
    def pip(self,*args):
        return subprocess.run([sys.executable,"-m","pip","--isolated","--python",str(self.python),*args],env=self.env,cwd=self.root,
            capture_output=True,timeout=60,check=False)
    def install(self):
        return self.pip("install","--disable-pip-version-check","--no-cache-dir","--no-index","--only-binary=:all:",
                        "--find-links",str(self.wheels),"--require-hashes","-r",str(self.lock))
    def test_real_pip_verified_artifacts_and_dependency(self):
        result=self.install();self.assertEqual(result.returncode,0)
        self.assertEqual(self.pip("check").returncode,0)
        r=subprocess.run([str(self.python),"-c","import qualityrpa_fixture_root, qualityrpa_fixture_helper"],env=self.env,cwd=self.root,capture_output=True,timeout=10)
        self.assertEqual(r.returncode,0)
    def test_real_pip_rejects_tampered_wheel(self):
        self.main.write_bytes(self.main.read_bytes()+b"TAMPERED_SYNTHETIC")
        r=self.install();self.assertNotEqual(r.returncode,0)
        self.assertIn(b"hash",r.stderr.lower())
    def test_real_pip_rejects_missing_transitive_hash(self):
        self.lock.write_text(self.main_line)
        r=self.install();self.assertNotEqual(r.returncode,0)
        self.assertIn(b"hash",r.stderr.lower())
    def test_real_pip_missing_artifact_blocks(self):
        self.helper.unlink()
        r=self.install();self.assertNotEqual(r.returncode,0)
    def test_real_pip_incorrect_digest_blocks(self):
        self.lock.write_text(self.main_line.replace(hashlib.sha256(self.main.read_bytes()).hexdigest(),"0"*64)+self.helper_line)
        r=self.install();self.assertNotEqual(r.returncode,0)
        self.assertIn(b"hash",r.stderr.lower())

if __name__=="__main__": unittest.main(verbosity=2)
