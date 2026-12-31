"""Discover candidate scanner wheel pins without installing or executing scanner code."""
import json
from pathlib import Path
import sys
import tempfile
import venv
import resolve_candidate_locks as r

DIRECT = {"pip-audit": "2.10.1", "pip": "26.3.1"}
BOOTSTRAP_SHA256 = "5a08f47025d7d2502ca1434017098ba9ad26ab253cbfde8065aa4accc0d22afb"

def scan_metadata(folder, fetch=r.release_metadata):
    packages={}
    findings=[]
    for path in sorted(folder.iterdir()):
        if not path.is_file():
            raise ValueError("UNEXPECTED_DIRECTORY")
        name,ver=r.wheel_identity(path)
        if name in packages:
            raise ValueError("DUPLICATE_SCANNER_PACKAGE")
        if name=="pip" and (ver!=DIRECT["pip"] or r.digest(path)!=BOOTSTRAP_SHA256):
            raise ValueError("BOOTSTRAP_PIN_DRIFT")
        data=fetch(name,ver)
        packages[name]=r.verify_published(path,name,ver,data)
        vulns=data.get("vulnerabilities")
        if not isinstance(vulns,list):
            raise ValueError("ADVISORY_METADATA_MISSING")
        for item in vulns:
            if not isinstance(item,dict) or not isinstance(item.get("id"),str):
                raise ValueError("INVALID_ADVISORY")
            findings.append({"package":name,"version":ver,"id":item["id"]})
    if any(name not in packages or packages[name]["version"]!=ver for name,ver in DIRECT.items()):
        raise ValueError("DIRECT_SCANNER_VERSION_DRIFT")
    lock="".join(f"{n}=={x['version']} --hash=sha256:{x['sha256']}\n" for n,x in sorted(packages.items()))
    r.policy.rows(lock,hashed=True)
    return lock,list(packages.values()),findings

def main():
    if sys.argv[1:]!=["--execute"]:
        raise SystemExit("Explicit --execute required")
    report={"status":"BLOCKED","target":"windows-x64-py312","production_gate":"BLOCKED","scanner_installed":False,"scanner_executed":False}
    try:
        r.baseline()
        if r.native_target()!=report["target"]:
            raise ValueError("WINDOWS_X64_REQUIRED")
        with tempfile.TemporaryDirectory(prefix="qualityrpa-scanner-discovery-") as tmp:
            work=Path(tmp)
            log=work/"resolution.log"
            venv.EnvBuilder(with_pip=True).create(work/"venv")
            py=work/"venv"/"Scripts"/"python.exe"
            boot=work/"boot";boot.mkdir()
            r.pip_run(py,["download","--index-url",r.INDEX,"--only-binary=:all:","--require-hashes","--no-deps","-r",r.ROOT/"ci/pip-bootstrap.txt","--dest",boot],log)
            files=list(boot.iterdir())
            if len(files)!=1 or r.wheel_identity(files[0])!=("pip","26.3.1"):
                raise ValueError("BOOTSTRAP_WHEEL_INVALID")
            report["bootstrap"]=r.verify_published(files[0],"pip","26.3.1",r.release_metadata("pip","26.3.1"))
            r.pip_run(py,["install","--no-index","--find-links",boot,"--only-binary=:all:","--require-hashes","--no-deps","-r",r.ROOT/"ci/pip-bootstrap.txt"],log)
            wheels=work/"wheels";wheels.mkdir()
            r.pip_run(py,["download","--index-url",r.INDEX,"--only-binary=:all:","--dest",wheels,"pip-audit==2.10.1","pip==26.3.1"],log)
            lock,packages,findings=scan_metadata(wheels)
            lockpath=work/"scanner-lock.txt";lockpath.write_text(lock,encoding="utf-8",newline="\n")
            offline=work/"offline";offline.mkdir()
            r.pip_run(py,["download","--no-index","--find-links",wheels,"--only-binary=:all:","--require-hashes","-r",lockpath,"--dest",offline],log)
            if {p.name:r.digest(p) for p in offline.iterdir()}!={p.name:r.digest(p) for p in wheels.iterdir()}:
                raise ValueError("OFFLINE_REPLAY_MISMATCH")
            report.update(status="REVIEW_REQUIRED" if findings else "CANDIDATE_REVIEW_REQUIRED",
                package_count=len(packages),packages=packages,known_pypi_advisories=findings,offline_replay="PASS",lock_sha256=r.digest(lockpath))
            print("LOCK_BEGIN")
            print(lock,end="")
            print("LOCK_END")
    except Exception as e:
        report["error_type"]=type(e).__name__
        report["error_code"]=str(e)[:180] if isinstance(e,ValueError) else "RESOLUTION_OR_METADATA_ERROR"
    print("REPORT_BEGIN")
    print(json.dumps(report,sort_keys=True,indent=2))
    print("REPORT_END")
    return 0 if report["status"]=="CANDIDATE_REVIEW_REQUIRED" else 2

if __name__=="__main__":
    sys.exit(main())
