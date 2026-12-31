"""B19-A: native CPython wheel acquisition and candidate lock evidence, no app installation."""
import argparse
import email.parser
import hashlib
import json
import os
from pathlib import Path
import platform
import ssl
import subprocess
import sys
import tempfile
import urllib.request
import venv
import zipfile

import verify_hashed_lock as policy

ROOT = Path(__file__).resolve().parents[1]
BASELINE = {
    "requirements.txt": "3bbee649aba37f28dd69b6674b35182ff8fa0f2f2477f6d5c4d564019e1a17b1",
    "ci/constraints.txt": "43b6d8289c2d5a76619fbfa104702e62477a703fb3176a43488994aef866a53e",
    "ci/pip-bootstrap.txt": "d23b3fd623be76cd574edcc29775bebb584dad5a0918703934bf9e1a5bf5bd8e",
    "scripts/verify_hashed_lock.py": "321c484d9128c2bb71667cbb1163beef03c5983e50d2e03fd2a3d146a6fb1f37",
}
INDEX = "https://pypi.org/simple"

def digest(path):
    with Path(path).open("rb") as f:
        return hashlib.file_digest(f, "sha256").hexdigest()

def baseline(root=ROOT):
    for name, expected in BASELINE.items():
        if digest(root/name) != expected:
            raise ValueError("BASELINE_CHANGED: " + name)
    return [(root/p).read_text(encoding="utf-8") for p in ("requirements.txt", "ci/constraints.txt", "ci/pip-bootstrap.txt")]

def native_target():
    if platform.python_implementation() != "CPython" or sys.version_info[:3] != (3,12,10):
        raise ValueError("CPYTHON_3_12_10_REQUIRED")
    if platform.machine().lower() not in ("x86_64","amd64") or sys.maxsize <= 2**32:
        raise ValueError("X64_REQUIRED")
    if sys.platform == "win32":
        return "windows-x64-py312"
    if sys.platform == "linux":
        release = platform.freedesktop_os_release()
        if release.get("ID") == "ubuntu" and release.get("VERSION_ID") == "24.04":
            return "linux-x64-py312"
    raise ValueError("NATIVE_WINDOWS_OR_UBUNTU_24_04_REQUIRED")

def wheel_identity(path):
    if path.suffix != ".whl" or path.is_symlink():
        raise ValueError("NOT_REGULAR_WHEEL")
    with zipfile.ZipFile(path) as z:
        matches=[i for i in z.infolist() if i.filename.endswith(".dist-info/METADATA") and i.filename.count("/") == 1]
        if len(matches)!=1 or matches[0].file_size>2*1024*1024:
            raise ValueError("WHEEL_METADATA_INVALID")
        msg=email.parser.BytesParser().parsebytes(z.read(matches[0]))
    names=msg.get_all("Name",[]); versions=msg.get_all("Version",[])
    if len(names)!=1 or len(versions)!=1 or not policy.PIN.fullmatch(names[0]+"=="+versions[0]):
        raise ValueError("WHEEL_IDENTITY_INVALID")
    n=policy.normalized(names[0]); v=versions[0]
    prefix=n.replace("-","_")+"-"+v+"-"
    if not path.name.lower().startswith(prefix.lower()):
        raise ValueError("WHEEL_FILENAME_MISMATCH")
    return n,v

class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*args,**kwargs):
        return None

def release_metadata(name, version):
    url=f"https://pypi.org/pypi/{name}/{version}/json"
    opener=urllib.request.build_opener(NoRedirect(),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
    with opener.open(urllib.request.Request(url,headers={"Accept":"application/json","User-Agent":"QualityRPA-B19A/1"}),timeout=30) as r:
        raw=r.read(8*1024*1024+1)
    if len(raw)>8*1024*1024: raise ValueError("METADATA_TOO_LARGE")
    return json.loads(raw)

def verify_published(path, name, version, data):
    info=data["info"]
    if policy.normalized(info["name"])!=name or info["version"]!=version:
        raise ValueError("PYPI_RELEASE_MISMATCH")
    items=[x for x in data["urls"] if x["filename"]==path.name]
    actual=digest(path)
    if len(items)!=1: raise ValueError("PYPI_FILE_NOT_UNIQUE")
    item=items[0]
    if item.get("yanked") is not False or item.get("packagetype")!="bdist_wheel":
        raise ValueError("PYPI_FILE_YANKED_OR_NOT_WHEEL")
    if item["digests"]["sha256"]!=actual or item["size"]!=path.stat().st_size:
        raise ValueError("PYPI_DIGEST_OR_SIZE_MISMATCH")
    return {"name":name,"version":version,"filename":path.name,"sha256":actual,"size":path.stat().st_size}

def lock_from_wheels(folder, inputs, fetch=release_metadata):
    direct, constraints, boot=inputs
    allowed=policy.rows(constraints,hashed=False)
    seen={}
    for path in sorted(folder.iterdir()):
        if not path.is_file(): raise ValueError("UNEXPECTED_WHEEL_DIRECTORY")
        n,v=wheel_identity(path)
        if n in seen or n=="pip" or allowed.get(n,(None,))[0]!=v:
            raise ValueError("UNEXPECTED_PACKAGE_OR_VERSION")
        seen[n]=verify_published(path,n,v,fetch(n,v))
    lock="".join(f"{n}=={x['version']} --hash=sha256:{x['sha256']}\n" for n,x in sorted(seen.items()))
    policy.validate(direct,constraints,boot,lock)
    return lock,list(seen.values())

def pip_env():
    env={k:v for k,v in os.environ.items() if not k.upper().startswith(("PIP_","PYTHON"))}
    env["PIP_CONFIG_FILE"]=os.devnull
    return env

def pip_run(python, args, log):
    cmd=[str(python),"-I","-m","pip","--isolated","--disable-pip-version-check","--no-input","--no-cache-dir",*map(str,args)]
    with log.open("a",encoding="utf-8") as f:
        subprocess.run(cmd,env=pip_env(),cwd=log.parent,stdout=f,stderr=subprocess.STDOUT,check=True,timeout=900)

def run(out):
    inputs=baseline()
    target=native_target()
    out.mkdir(parents=True,exist_ok=False)
    log=out/"resolution.log"
    report={"target":target,"platform":platform.platform(),"python":platform.python_version(),"source_commit":"2457ca3d4a6ff05eb2327abe5422856f9b88a81a","baseline":BASELINE,"status":"BLOCKED","production_gate":"BLOCKED","dependency_installation":"NOT_PERFORMED"}
    try:
        with tempfile.TemporaryDirectory(prefix="qualityrpa-b19a-") as scratch:
            work=Path(scratch); envdir=work/"venv"
            venv.EnvBuilder(with_pip=True,clear=False).create(envdir)
            py=envdir/("Scripts/python.exe" if sys.platform=="win32" else "bin/python")
            bootdir=work/"bootstrap"; bootdir.mkdir()
            pip_run(py,["download","--index-url",INDEX,"--only-binary=:all:","--require-hashes","--no-deps","-r",ROOT/"ci/pip-bootstrap.txt","--dest",bootdir],log)
            bootfiles=list(bootdir.iterdir())
            if len(bootfiles)!=1 or wheel_identity(bootfiles[0])!=("pip","26.3.1"):
                raise ValueError("BOOTSTRAP_WHEEL_INVALID")
            report["bootstrap"]=verify_published(bootfiles[0],"pip","26.3.1",release_metadata("pip","26.3.1"))
            pip_run(py,["install","--no-index","--find-links",bootdir,"--only-binary=:all:","--require-hashes","--no-deps","-r",ROOT/"ci/pip-bootstrap.txt"],log)
            wheels=work/"wheels"; wheels.mkdir()
            pip_run(py,["download","--index-url",INDEX,"--only-binary=:all:","-r",ROOT/"requirements.txt","-c",ROOT/"ci/constraints.txt","--dest",wheels],log)
            lock, inventory=lock_from_wheels(wheels,inputs)
            lock_path=work/(target+".txt"); lock_path.write_text(lock,encoding="utf-8",newline="\n")
            offline=work/"offline"; offline.mkdir()
            pip_run(py,["download","--no-index","--find-links",wheels,"--only-binary=:all:","--require-hashes","-r",lock_path,"--dest",offline],log)
            if {p.name:digest(p) for p in offline.iterdir()}!={p.name:digest(p) for p in wheels.iterdir()}:
                raise ValueError("OFFLINE_REPLAY_MISMATCH")
            report.update(status="CANDIDATE_REVIEW_REQUIRED",package_count=len(inventory),packages=inventory,offline_replay="PASS",lock_sha256=digest(lock_path))
            (out/lock_path.name).write_bytes(lock_path.read_bytes())
    except Exception as exc:
        report["status"]="BLOCKED"
        report["error_type"]=type(exc).__name__
        report["error"]=str(exc)[:500]
        for p in out.glob("*.txt"): p.unlink()
    finally:
        (out/"report.json").write_text(json.dumps(report,indent=2,sort_keys=True)+"\n",encoding="utf-8")
    return report

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--output",type=Path,required=True)
    p.add_argument("--execute",action="store_true",help="Allow public PyPI downloads and temporary pip bootstrap")
    a=p.parse_args()
    if not a.execute: p.error("--execute required; no network without explicit opt-in")
    try: report=run(a.output.resolve())
    except Exception as exc:
        print("B19A=BLOCKED",str(exc)); return 2
    print("B19A="+report["status"])
    print("EVIDENCE="+str(a.output.resolve()))
    print("PRODUCTION_GATE=BLOCKED")
    return 0 if report["status"]=="CANDIDATE_REVIEW_REQUIRED" else 2

if __name__=="__main__": sys.exit(main())
