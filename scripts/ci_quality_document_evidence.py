"""IND33-D3: fail-closed integrated synthetic document certification."""
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys

from scripts.ci_quality_evidence import EvidenceError,strict_object

ROOT=Path(__file__).resolve().parents[1]
MATRIX=ROOT/"docs/security/ind33d3-evidence-matrix.json"
SCOPE="IND33_DOCUMENT_SYNTHETIC_ONLY"
PHASES={
    "B1":("scripts.ci_quality_document_families","B1_",51,"IND33B1_CASES"),
    "B2B":("scripts.ci_quality_signed_families","B2_",42,"IND33B2B_CASES"),
    "C2":("scripts.ci_quality_family_receipts","C2_",36,"IND33C2_CASES"),
    "D1":("scripts.ci_quality_document_process_lab","D1_",27,"IND33D1_CASES"),
    "D2":("scripts.ci_quality_document_adversarial","D2_",79,"IND33D2_CASES"),
}
# Closed artifact set: bind evidence to checked-in implementations, migrations,
# test runners and the workflow that executed the gate.
SOURCES=(
    "app/quality_document_lifecycle.py",
    "app/quality_document_proof.py",
    "app/quality_document_reconciliation.py",
    "db/ind33b/001_document_families.sql",
    "db/ind33b2b/001_signed_family_decisions.sql",
    "db/ind33c2/001_signed_receipt_reader.sql",
    "scripts/ci_quality_document_families.py",
    "scripts/ci_quality_signed_families.py",
    "scripts/ci_quality_family_receipts.py",
    "scripts/ci_quality_document_process.py",
    "scripts/ci_quality_document_process_lab.py",
    "scripts/ci_quality_document_adversarial.py",
    "scripts/ci_quality_document_evidence.py",
    "tests/test_quality_document_lifecycle.py",
    "tests/test_quality_document_families.py",
    "tests/test_quality_document_proof.py",
    "tests/test_quality_signed_families.py",
    "tests/test_quality_document_reconciliation.py",
    "tests/test_quality_family_receipts.py",
    "tests/test_quality_document_process.py",
    "tests/test_quality_document_adversarial.py",
    "tests/test_quality_document_evidence.py",
    ".github/workflows/qualityrpa-ind32-local.yml",
)
MAX_BYTES=65536
BLOCKERS=("STAGING_DEPLOYMENT=BLOCKED","PRODUCTION_PROMOTION=BLOCKED")


def load_matrix(path=MATRIX):
    raw=path.read_bytes()
    if not raw or len(raw)>MAX_BYTES:
        raise EvidenceError("document matrix size invalid")
    data=json.loads(raw,object_pairs_hook=strict_object)
    if (type(data) is not dict or set(data)!={"schema","scope","phases"} or
            type(data["schema"]) is not int or data["schema"]!=1 or data["scope"]!=SCOPE):
        raise EvidenceError("document matrix schema invalid")
    spec=data["phases"]
    if type(spec) is not dict or set(spec)!=set(PHASES):
        raise EvidenceError("document matrix phases invalid")
    all_cases=set()
    for phase,(_,prefix,count,count_key) in PHASES.items():
        entry=spec[phase]
        if type(entry) is not dict or set(entry)!={"count","cleanup","cases"}:
            raise EvidenceError("document matrix entry invalid")
        if entry["count"]!=count_key or entry["cleanup"]!="IND33"+phase+"_DISPOSABLE_CLUSTER_REMOVED":
            raise EvidenceError("document matrix control invalid")
        cases=entry["cases"]
        if type(cases) is not list or len(cases)!=count or count<=0:
            raise EvidenceError("document matrix count invalid")
        if any(type(case) is not str or not re.fullmatch(prefix+r"[A-Za-z0-9_]+",case) for case in cases):
            raise EvidenceError("document matrix case invalid")
        if len(set(cases))!=count or all_cases.intersection(cases):
            raise EvidenceError("document matrix duplicate case")
        all_cases.update(cases)
    return spec,hashlib.sha256(raw).hexdigest()


def expected_lines(phase,spec):
    if phase not in PHASES:
        raise EvidenceError("unknown document phase")
    row=spec[phase]
    return [*(case+"=PASS" for case in row["cases"]),row["count"]+"="+str(PHASES[phase][2]),
            row["cleanup"]+"=PASS",*BLOCKERS]


@dataclass(frozen=True)
class DocumentEvidence:
    phase:str
    cases:int
    stdout_sha256:str


def verify_phase(phase,spec,output,returncode,stderr):
    if phase not in PHASES:
        raise EvidenceError("unknown document phase")
    if type(returncode) is not int or returncode!=0:
        raise EvidenceError(phase+": document lab failed")
    if type(output) is not bytes or not output or len(output)>MAX_BYTES or type(stderr) is not bytes or stderr:
        raise EvidenceError(phase+": document lab output invalid")
    try:
        decoded=output.decode("ascii")
    except UnicodeError:
        raise EvidenceError(phase+": document evidence encoding invalid") from None
    # Exact LF-separated output; reject non-ASCII controls, missing final
    # newline, duplicated/missing/reordered markers or extra diagnostics.
    expected="\n".join(expected_lines(phase,spec))+"\n"
    if decoded!=expected:
        raise EvidenceError(phase+": document evidence mismatch")
    return DocumentEvidence(phase,PHASES[phase][2],hashlib.sha256(output).hexdigest())


def source_hashes(root=ROOT):
    result={}
    for name in SOURCES:
        path=root/name
        if not path.is_file() or path.resolve()!=path.absolute():
            raise EvidenceError("document evidence source missing or redirected")
        content=path.read_bytes()
        if not content or len(content)>1_000_000:
            raise EvidenceError("document evidence source size invalid")
        result[name]=hashlib.sha256(content).hexdigest()
    return result


def valid_sha(value,length):
    return type(value) is str and re.fullmatch(r"[a-f0-9]{"+str(length)+"}",value) is not None


def consolidate(results,matrix_digest,head,sources):
    if not valid_sha(head,40) or not valid_sha(matrix_digest,64):
        raise EvidenceError("document commit/matrix identity invalid")
    if type(sources) is not dict or set(sources)!=set(SOURCES) or any(not valid_sha(v,64) for v in sources.values()):
        raise EvidenceError("document source identity invalid")
    if type(results) is not list or len(results)!=len(PHASES):
        raise EvidenceError("missing document phases")
    for result,phase in zip(results,PHASES):
        if (type(result) is not DocumentEvidence or result.phase!=phase or type(result.cases) is not int
            or result.cases!=PHASES[phase][2] or not valid_sha(result.stdout_sha256,64)):
            raise EvidenceError("document phase binding invalid")
    return {"scope":SCOPE,"commit":head,"matrix_sha256":matrix_digest,"source_sha256":sources,
            "phases":[{"phase":r.phase,"cases":r.cases,"stdout_sha256":r.stdout_sha256} for r in results],
            "distinct_document_lab_cases":sum(r.cases for r in results),
            "result":"DOCUMENT_SYNTHETIC_EVIDENCE_PASS","staging":"BLOCKED","production":"BLOCKED",
            "operational_certification":False,"os_isolation_certified":False}


def child_env():
    return {**{k:os.environ[k] for k in ("PATH","HOME","TMPDIR") if k in os.environ},
            "LC_ALL":"C","LANG":"C","PYTHONNOUSERSITE":"1","PYTHONDONTWRITEBYTECODE":"1"}


def run_gate(head,*,runner=subprocess.run):
    if not valid_sha(head,40):
        raise EvidenceError("document commit identity invalid")
    spec,matrix_digest=load_matrix()
    sources=source_hashes()
    results=[]
    for phase,(module,_,_,_) in PHASES.items():
        print("IND33D3_PHASE_"+phase+"=RUNNING",flush=True)
        child=runner([sys.executable,"-m",module],cwd=ROOT,capture_output=True,timeout=150,
                     check=False,env=child_env(),close_fds=True)
        result=verify_phase(phase,spec,child.stdout,child.returncode,child.stderr)
        results.append(result)
        for line in expected_lines(phase,spec):
            print(line,flush=True)
    if source_hashes()!=sources or load_matrix()[1]!=matrix_digest:
        raise EvidenceError("document evidence source changed during gate")
    return consolidate(results,matrix_digest,head,sources)


def clean_checkout(head):
    if not valid_sha(head,40):
        raise EvidenceError("GITHUB_SHA missing or invalid")
    revision=subprocess.run(["git","rev-parse","HEAD"],cwd=ROOT,capture_output=True,check=False,timeout=10)
    if revision.returncode!=0 or revision.stderr or revision.stdout.strip()!=head.encode("ascii"):
        raise EvidenceError("document checkout identity mismatch")
    status=subprocess.run(["git","status","--porcelain"],cwd=ROOT,capture_output=True,check=False,timeout=10)
    if status.returncode!=0 or status.stdout or status.stderr:
        raise EvidenceError("document checkout not clean")


def main():
    head=os.environ.get("GITHUB_SHA")
    clean_checkout(head)
    result=run_gate(head)
    clean_checkout(head)
    print("IND33D3_SUMMARY="+json.dumps(result,sort_keys=True,separators=(",",":")),flush=True)
    print("IND33D3_CASES="+str(result["distinct_document_lab_cases"]),flush=True)
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED",flush=True)


if __name__=="__main__":
    try:
        main()
    except (EvidenceError,OSError,ValueError,subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc,EvidenceError) else "IND33D3 evidence gate failed; details withheld",file=sys.stderr)
        sys.exit(1)
