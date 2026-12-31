"""Strict target-specific pip lock admission. Standard library only.
Validate reviewed hashes; never resolve/fetch packages or authorize release.
"""
import argparse
import importlib.metadata as metadata
import json
from pathlib import Path
import re
import sys

NAME=r"[A-Za-z0-9][A-Za-z0-9_.-]{0,119}"
VERSION=r"[0-9][A-Za-z0-9.!+_-]{0,79}"
PIN=re.compile(rf"({NAME})==({VERSION})")
LOCK=re.compile(rf"({NAME})==({VERSION})((?: --hash=sha256:[0-9a-f]{{64}})+)")
HASH=re.compile(r"--hash=sha256:([0-9a-f]{64})")
MAX=1500
class LockError(ValueError): pass

def normalized(name):
    return re.sub(r"[-_.]+","-",name).lower()

def rows(text, *, hashed):
    """Canonical one-line exact pins only. No URLs, index options or markers."""
    if not isinstance(text,str) or len(text)>2*1024*1024:
        raise LockError("LOCK_SIZE")
    result={}
    for raw in text.splitlines():
        line=raw.strip()
        if not line or line.startswith("#"): continue
        m=(LOCK if hashed else PIN).fullmatch(line)
        if not m: raise LockError("LOCK_SYNTAX")
        name,version=m.group(1,2)
        name=normalized(name)
        if name in result or len(result)>=MAX: raise LockError("LOCK_DUPLICATE_OR_LIMIT")
        hashes=HASH.findall(m.group(3)) if hashed else []
        if len(hashes)!=len(set(hashes)): raise LockError("DUPLICATE_HASH")
        result[name]=(version,hashes)
    if not result: raise LockError("LOCK_EMPTY")
    return result

def validate(direct,constraints,bootstrap,lock):
    d=rows(direct,hashed=False); c=rows(constraints,hashed=False)
    boot=rows(bootstrap,hashed=True); locked=rows(lock,hashed=True)
    if set(boot)!={"pip"} or "pip" in locked or boot["pip"][0]!=c.get("pip",(None,))[0]:
        raise LockError("BOOTSTRAP_MISMATCH")
    if not set(d)<=set(locked) or not set(locked)<=set(c):
        raise LockError("LOCK_COVERAGE")
    if any(d[k][0]!=locked[k][0] for k in d) or any(locked[k][0]!=c[k][0] for k in locked):
        raise LockError("LOCK_VERSION_DRIFT")
    return {k:v[0] for k,v in {**locked,**boot}.items()}

def installed_matches(expected,distributions):
    observed={}
    for dist in distributions:
        name=dist.metadata.get("Name"); version=dist.version
        if not isinstance(name,str) or not re.fullmatch(NAME,name) or not isinstance(version,str):
            raise LockError("INVALID_INSTALLED_METADATA")
        n=normalized(name)
        if n in observed or len(observed)>=MAX: raise LockError("INSTALLED_DUPLICATE_OR_LIMIT")
        if dist.read_text("direct_url.json") is not None: raise LockError("DIRECT_SOURCE")
        observed[n]=version
    if observed!=expected: raise LockError("INSTALLED_COVERAGE_OR_VERSION")
    return len(observed)

def run(root,lock_path,verify_installed=False):
    root=Path(root)
    result=validate(*[(root/p).read_text(encoding="utf-8") for p in ("requirements.txt","ci/constraints.txt","ci/pip-bootstrap.txt")],Path(lock_path).read_text(encoding="utf-8"))
    if verify_installed:
        installed_matches(result,metadata.distributions())
    return {"status":"PASS","packages_expected":len(result),"installed_verified":verify_installed,"production_promotion":"BLOCKED"}

def main():
    parser=argparse.ArgumentParser()
    parser.add_argument("lock",type=Path)
    parser.add_argument("--installed",action="store_true")
    args=parser.parse_args()
    try:
        report=run(Path(__file__).resolve().parents[1],args.lock,args.installed)
    except (OSError,ValueError,TypeError,KeyError):
        print(json.dumps({"status":"BLOCKED","reason":"LOCK_OR_INVENTORY_INVALID","production_promotion":"BLOCKED"}))
        return 2
    print(json.dumps(report,sort_keys=True))
    return 0

if __name__=="__main__": sys.exit(main())
