"""IND34-C3-B5: one-shot synthetic custody signer subprocesses.

HMAC verifier retains the synthetic signing keys, so this is process/channel
separation, not independent real-world custody or authentication of humans.
"""
from dataclasses import asdict
import json
import os
from pathlib import Path
import subprocess
import sys
from threading import Lock

from app.identity import Unavailable
from app.quality_recovery_key_lifecycle import Approval, CUSTODIANS, approve, resolve_recovery
from scripts.ci_postgres_rls import process_env

MAX_MESSAGE=4096
MAX_RESOLUTIONS=128
ROOT=Path(__file__).resolve().parents[1]


def _parse(raw):
    if type(raw) is not str or not 1<=len(raw)<=MAX_MESSAGE or not raw.isascii():
        raise Unavailable()
    def unique(pairs):
        data={}
        for k,v in pairs:
            if k in data:
                raise Unavailable()
            data[k]=v
        return data
    try:
        result=json.loads(raw,object_pairs_hook=unique)
        if type(result) is not dict:
            raise Unavailable()
        return result
    except Exception:
        raise Unavailable() from None


def request_approval(role,key,registry_tag,backup_tag,now):
    if type(role) is not str or role not in CUSTODIANS or type(key) is not bytes or len(key)!=32:
        raise Unavailable()
    try:
        payload=json.dumps({"key":key.hex(),"registry_tag":registry_tag,"backup_tag":backup_tag,"now":now},
                           separators=(",",":"))
        if len(payload)>MAX_MESSAGE:
            raise Unavailable()
        # No secret in argv or inherited environment. Fixed module, fixed role.
        result=subprocess.run([sys.executable,"-m","scripts.retention_custodian_process",role],
                               input=payload,text=True,capture_output=True,env=process_env(),cwd=ROOT,
                               timeout=10,check=False)
        if result.returncode:
            raise Unavailable()
        out=_parse(result.stdout)
        if (set(out)!={"pid","approval"} or type(out["pid"]) is not int or out["pid"]<=0
                or out["pid"]==os.getpid() or type(out["approval"]) is not dict):
            raise Unavailable()
        a=Approval(**out["approval"])
        # Authenticated MAC is verified by resolve_recovery, not by this transport.
        if (a.role!=role or a.registry_tag!=registry_tag or a.backup_tag!=backup_tag or a.issued!=now):
            raise Unavailable()
        return a
    except Exception:
        raise Unavailable() from None


class RecoveryGate:
    """One successful resolution per exact approval pair in this process.

    An operational durable consumption ledger is still required across restarts.
    """
    def __init__(self):
        self._used=set()
        self._lock=Lock()
    def resolve(self,**kwargs):
        approvals=kwargs.get("approvals")
        if (type(approvals) is not tuple or len(approvals)!=2
                or any(type(a) is not Approval or type(a.tag) is not str for a in approvals)):
            raise Unavailable()
        ref=tuple(sorted(a.tag for a in approvals))
        with self._lock:
            if ref in self._used or len(self._used)>=MAX_RESOLUTIONS:
                raise Unavailable()
            resolved=resolve_recovery(**kwargs)
            self._used.add(ref)
            return resolved


def main():
    try:
        if len(sys.argv)!=2 or sys.argv[1] not in CUSTODIANS:
            raise Unavailable()
        d=_parse(sys.stdin.read(MAX_MESSAGE+1))
        if set(d)!={"key","registry_tag","backup_tag","now"} or type(d["key"]) is not str or len(d["key"])!=64:
            raise Unavailable()
        a=approve(sys.argv[1],bytes.fromhex(d["key"]),d["registry_tag"],d["backup_tag"],d["now"])
        print(json.dumps({"pid":os.getpid(),"approval":asdict(a)},separators=(",",":")))
    except Exception:
        print("Synthetic custody request refused",file=sys.stderr)
        sys.exit(1)


if __name__=="__main__":
    main()
