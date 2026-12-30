"""IND34-A: modest synthetic PostgreSQL document capacity baseline.

Measures signed-command round trips (in-process synthetic signing plus a
private psql process), not MFA, web APIs or production service capacity.
"""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
import json
import math
import os
import secrets
import sys
import tempfile
from threading import Barrier
import time

from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner
from app.quality_versioned_proof import KeyVersion
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,Lab,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import ScopedSocket
from scripts.ci_quality_signed_families import B2,statement
from scripts.ci_quality_family_receipts import C2

WORKERS=(1,2,4,8)
PROFILES=("same_tenant","two_tenants")
SAMPLES=16
# A laboratory watchdog, not a customer latency SLO.
MAX_ROUND_TRIP_NS=30_000_000_000


@dataclass(frozen=True)
class Task:
    tenant:str
    family:int
    record:int
    operation:str
    expected_version:int
    state:str
    to_version:int
    previous:int|None=None

    @property
    def review(self):
        return Review(self.tenant,ident("R",self.record),self.operation,self.expected_version,
                      ident("",self.record),ident("",self.family),f"{self.record:064x}",
                      "DEMO-AUTHOR","DEMO-REVIEWER","accepted")


def plan(profile,index):
    if profile not in PROFILES or type(index) is not int or not 0<=index<len(PROFILES)*len(WORKERS):
        raise ValueError("Unknown synthetic scenario")
    tasks=[]
    for i in range(SAMPLES):
        tenant=TENANTS[i%2] if profile=="two_tenants" else TENANTS[0]
        family=100_000+index*1000+i*2
        record=family+1
        mode=(i//2)%4
        if mode==0:
            tasks.append(Task(tenant,family,record,"doc-approve",1,"vigente",2))
        elif mode==1:
            tasks.append(Task(tenant,family,record,"doc-reject",1,"rejeitada",2))
        elif mode==2:
            tasks.append(Task(tenant,family,record,"doc-approve",1,"vigente",2,family))
        else:
            tasks.append(Task(tenant,family,record,"doc-obsolete",2,"obsoleta",3))
    return tuple(tasks)


def percentile_ns(samples,q):
    if (type(samples) is not tuple or not samples or any(type(v) is not int or v<=0 for v in samples)
            or type(q) is not int or not 1<=q<=100):
        raise ValueError("Invalid latency sample")
    return sorted(samples)[math.ceil(len(samples)*q/100)-1]


def metrics(profile,workers,latencies,wall_ns):
    if (profile not in PROFILES or type(workers) is not int or workers not in WORKERS
            or type(latencies) is not tuple or len(latencies)!=SAMPLES
            or type(wall_ns) is not int or wall_ns<=0):
        raise ValueError("Invalid scenario evidence")
    p50,p95,p99=(percentile_ns(latencies,q) for q in (50,95,99))
    if max(latencies)>MAX_ROUND_TRIP_NS or max(latencies)>wall_ns:
        raise RuntimeError("Capacity lab latency watchdog")
    return {"profile":profile,"workers":workers,"operations":len(latencies),
            "p50_ms":round(p50/1_000_000,3),"p95_ms":round(p95/1_000_000,3),
            "p99_ms":round(p99/1_000_000,3),"max_ms":round(max(latencies)/1_000_000,3),
            "wall_ms":round(wall_ns/1_000_000,3),"ops_per_second":round(len(latencies)*1e9/wall_ns,3)}


def run(lab):
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
    for tenant,key in keys.items():
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{tenant}',0,decode('{key.key.hex()}','hex'));",expected=["1"])
    signer=DocumentSigner(keys)
    client=ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
    all_rows=0
    fixture_receipts=0
    total=0
    reports=[]

    def create(t,family,n,revision):
        lab.sql(BOOTSTRAP,tx(t,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',family)}',{revision},"
            f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
            "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])

    def approve_fixture(t,family,n):
        lab.sql(BOOTSTRAP,tx(t,f"SELECT qrp_doc33.decide_fixture_revision('{ident('D',family)}',1,'{ident('R',n)}',"
            f"'{ident('',n+1_000_000)}','doc-approve',1,'DEMO-AUTHOR','DEMO-REVIEWER',"
            "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["committed"])

    for index,(profile,workers) in enumerate((p,w) for p in PROFILES for w in WORKERS):
        tasks=plan(profile,index)
        expected=[]
        receipts=[]
        for task in tasks:
            t=task.tenant
            if task.previous is not None:
                create(t,task.family,task.previous,1)
                approve_fixture(t,task.family,task.previous)
                fixture_receipts+=1
                create(t,task.family,task.record,2)
                expected.append(f"{t}|{ident('R',task.previous)}|substituida|3")
                all_rows+=1
            else:
                create(t,task.family,task.record,1)
                if task.operation=="doc-obsolete":
                    approve_fixture(t,task.family,task.record)
                    fixture_receipts+=1
            all_rows+=1
            expected.append(f"{t}|{ident('R',task.record)}|{task.state}|{task.to_version}")
            replaced="" if task.previous is None else ident("R",task.previous)
            receipts.append(f"{t}|{ident('R',task.record)}|{task.operation}|{task.to_version}|{task.state}|{replaced}|1")
        barrier=Barrier(workers)
        def execute(pair):
            i,task=pair
            if i<workers:
                barrier.wait(timeout=10)
            start=time.perf_counter_ns()
            now=int(time.time())
            proof=signer.issue(task.review,now,now+20)
            result=client.sql(RUNTIME[TENANTS.index(task.tenant)],tx(task.tenant,statement(proof)))
            elapsed=time.perf_counter_ns()-start
            if result!=["committed"]:
                raise RuntimeError("Capacity command did not commit")
            return elapsed
        start=time.perf_counter_ns()
        with ThreadPoolExecutor(max_workers=workers) as pool:
            latencies=tuple(pool.map(execute,enumerate(tasks)))
        wall=time.perf_counter_ns()-start
        report=metrics(profile,workers,latencies,wall)
        low=ident("R",min(t.family for t in tasks))
        high=ident("R",max(t.record for t in tasks))
        label=f"IND34A_{profile.upper()}_{workers}W"
        lab.check(label+"_STATES",BOOTSTRAP,f"SELECT tenant_id,record_id,state,version FROM qrp_doc33.revisions "
                  f"WHERE record_id BETWEEN '{low}' AND '{high}' ORDER BY tenant_id,record_id;",expected=sorted(expected))
        lab.check(label+"_RECEIPTS",BOOTSTRAP,f"SELECT e.tenant_id,e.record_id,e.command,e.to_version,e.to_state,"
                  f"e.replaced_record,b.key_version FROM qrp_doc33.receipts e JOIN qrp_doc33.signed_receipts b "
                  f"ON e.tenant_id=b.tenant_id AND e.intent_id=b.intent_id WHERE e.record_id BETWEEN '{low}' AND '{high}' "
                  "ORDER BY e.tenant_id,e.record_id;",expected=sorted(receipts))
        reports.append(report)
        total+=len(tasks)
        print("IND34A_METRICS="+json.dumps(report,sort_keys=True,separators=(",",":")),flush=True)

    lab.check("IND34A_EXACT_SIGNED_RECEIPTS",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;",expected=[str(total)])
    lab.check("IND34A_EXACT_BASE_RECEIPTS",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.receipts;",expected=[str(total+fixture_receipts)])
    lab.check("IND34A_EXACT_REVISION_ROWS",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.revisions;",expected=[str(all_rows)])
    lab.check("IND34A_NO_DUPLICATE_CURRENT",BOOTSTRAP,"SELECT count(*) FROM (SELECT tenant_id,family_id FROM qrp_doc33.revisions WHERE state='vigente' GROUP BY 1,2 HAVING count(*)>1) d;",expected=["0"])
    lab.check("IND34A_NO_DRAFT_LEFT",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.revisions WHERE state='rascunho';",expected=["0"])
    print("IND34A_SCENARIOS="+str(len(reports)),flush=True)
    print("IND34A_COMMITTED_OPERATIONS="+str(total),flush=True)
    print("IND34A_INVARIANT_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp34a-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            run(lab)
        finally:
            lab.stop()
    print("IND34A_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND34A failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND34A failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
