"""IND32-D5: fail-closed consolidated synthetic lab evidence gate.

Run only the fixed checked-in phase modules. Strictly compare complete output
with a frozen reviewed case inventory. Never print arbitrary child output.
"""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
MATRIX=ROOT/"docs/security/ind32d5-evidence-matrix.json"
PHASES={
    "B":("scripts.ci_quality_storage","Q32_",45,"IND32B_POSTGRES_CASES"),
    "C2":("scripts.ci_quality_target","C2_",15,"IND32C2_BRIDGE_CASES"),
    "C3":("scripts.ci_quality_execution","C3_",24,"IND32C3_CASES"),
    "D1":("scripts.ci_quality_approval_proof","D1_",29,"IND32D1_CASES"),
    "D2":("scripts.ci_quality_reconciliation","D2_",22,"IND32D2_CASES"),
    "D3":("scripts.ci_quality_versioned_proof","D3_",35,"IND32D3_CASES"),
    "D4":("scripts.ci_quality_scoped_roles","D4_",31,"IND32D4_CASES"),
}
MAX_BYTES=65536
BLOCKERS=("STAGING_DEPLOYMENT=BLOCKED","PRODUCTION_PROMOTION=BLOCKED")


class EvidenceError(RuntimeError):
    pass


def strict_object(pairs):
    result={}
    for key,value in pairs:
        if key in result:
            raise EvidenceError("duplicate matrix key")
        result[key]=value
    return result


def load_matrix(path=MATRIX):
    raw=path.read_bytes()
    if not raw or len(raw)>MAX_BYTES:
        raise EvidenceError("matrix size invalid")
    data=json.loads(raw,object_pairs_hook=strict_object)
    if type(data) is not dict or set(data)!={"schema","scope","phases"} or type(data["schema"]) is not int or data["schema"]!=1 or data["scope"]!="IND32_SYNTHETIC_ONLY":
        raise EvidenceError("matrix schema invalid")
    spec=data["phases"]
    if type(spec) is not dict or set(spec)!=set(PHASES):
        raise EvidenceError("matrix phases invalid")
    all_cases=set()
    for phase,(_,prefix,count,count_key) in PHASES.items():
        entry=spec[phase]
        if type(entry) is not dict or set(entry)!={"count","cleanup","cases"}:
            raise EvidenceError("matrix entry invalid")
        cases=entry["cases"]
        if entry["count"]!=count_key or entry["cleanup"]!="IND32"+phase+"_DISPOSABLE_CLUSTER_REMOVED":
            raise EvidenceError("matrix control invalid")
        if type(cases) is not list or len(cases)!=count:
            raise EvidenceError("matrix count invalid")
        if any(type(case) is not str or not re.fullmatch(prefix+r"[A-Z0-9_]+",case) for case in cases):
            raise EvidenceError("matrix case invalid")
        if len(set(cases))!=count or all_cases.intersection(cases):
            raise EvidenceError("matrix duplicate case")
        all_cases.update(cases)
    return spec,hashlib.sha256(raw).hexdigest()


def expected_lines(phase,spec):
    if phase not in PHASES:
        raise EvidenceError("unknown phase")
    row=spec[phase]
    return [*(case+"=PASS" for case in row["cases"]),row["count"]+"="+str(PHASES[phase][2]),
            row["cleanup"]+"=PASS",*BLOCKERS]


@dataclass(frozen=True)
class PhaseEvidence:
    phase: str
    cases: int
    digest: str


def verify_phase(phase,spec,output,returncode,stderr):
    if phase not in PHASES:
        raise EvidenceError("unknown phase")
    if type(returncode) is not int or returncode!=0:
        raise EvidenceError(phase+": process failed")
    if type(output) is not bytes or not output or len(output)>MAX_BYTES or type(stderr) is not bytes or stderr:
        raise EvidenceError(phase+": output invalid")
    # Reject invalid encoding, extra lines, duplicates, missing evidence,
    # wrong counters, wrong order, cleanup failure and any promotion claim.
    try:
        lines=output.decode("ascii").splitlines()
    except UnicodeError:
        raise EvidenceError(phase+": output encoding invalid") from None
    if lines!=expected_lines(phase,spec):
        raise EvidenceError(phase+": evidence mismatch")
    return PhaseEvidence(phase,PHASES[phase][2],hashlib.sha256(output).hexdigest())


def consolidate(results,matrix_digest,head):
    if type(head) is not str or not re.fullmatch(r"[a-f0-9]{40}",head):
        raise EvidenceError("commit identity invalid")
    if type(matrix_digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",matrix_digest):
        raise EvidenceError("matrix digest invalid")
    if type(results) is not list or len(results)!=len(PHASES):
        raise EvidenceError("missing phases")
    for result,phase in zip(results,PHASES):
        if (type(result) is not PhaseEvidence or result.phase!=phase
            or type(result.cases) is not int or result.cases!=PHASES[phase][2]
            or type(result.digest) is not str or not re.fullmatch(r"[a-f0-9]{64}",result.digest)):
            raise EvidenceError("phase binding invalid")
    return {"scope":"IND32_SYNTHETIC_ONLY","commit":head,"matrix_sha256":matrix_digest,
            "phases":[{"phase":r.phase,"cases":r.cases,"stdout_sha256":r.digest} for r in results],
            "distinct_lab_cases":sum(r.cases for r in results),
            "result":"SYNTHETIC_EVIDENCE_PASS","staging":"BLOCKED","production":"BLOCKED"}


def run_gate(head,*,runner=subprocess.run):
    spec,digest=load_matrix()
    results=[]
    for phase,(module,_,_,_) in PHASES.items():
        print("IND32D5_PHASE_"+phase+"=RUNNING",flush=True)
        # Fixed command, no user supplied arguments, no external network.
        child=runner([sys.executable,"-m",module],cwd=ROOT,capture_output=True,timeout=150,check=False)
        result=verify_phase(phase,spec,child.stdout,child.returncode,child.stderr)
        results.append(result)
        # Emit only validated, frozen output, not arbitrary diagnostics.
        for line in expected_lines(phase,spec):
            print(line,flush=True)
    return consolidate(results,digest,head)


def main():
    head=os.environ.get("GITHUB_SHA")
    if type(head) is not str or not re.fullmatch(r"[a-f0-9]{40}",head):
        raise EvidenceError("GITHUB_SHA missing or invalid")
    actual=subprocess.run(["git","rev-parse","HEAD"],cwd=ROOT,capture_output=True,check=False,timeout=10)
    if actual.returncode!=0 or actual.stdout.strip()!=head.encode("ascii"):
        raise EvidenceError("checkout identity mismatch")
    result=run_gate(head)
    print("IND32D5_SUMMARY="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
    print("IND32D5_CASES="+str(result["distinct_lab_cases"]),flush=True)
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED",flush=True)


if __name__=="__main__":
    try:
        main()
    except (EvidenceError,OSError,ValueError,subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc,EvidenceError) else "IND32D5 evidence gate failed; details withheld",file=sys.stderr)
        sys.exit(1)
