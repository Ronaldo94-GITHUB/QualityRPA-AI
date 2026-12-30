"""IND34-C2-A private PostgreSQL lab; provision synthetic readers only."""
from concurrent.futures import ThreadPoolExecutor
from datetime import date
import json
import os
from pathlib import Path
import re
import secrets
import sys
import tempfile
from threading import Barrier

from app.quality_document_retention import Policy, Revision, plan_retention
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, DATABASE, Lab, TOKEN, pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS, create, decide, ident, tx
from scripts.ci_quality_signed_families import B2
from scripts.ci_quality_family_receipts import C2

C2A = Path(__file__).resolve().parents[1] / "db/ind34c2/001_retention_inventory.sql"
ROLES = ("qrp_retention_a", "qrp_retention_b")
READ = "SELECT qrp_doc33.read_retention_inventory()"


def read_sql(lab, role, body, *, error=None):
    if role not in ROLES:
        raise ValueError("Unknown retention reader")
    result = lab.run(["psql", "-X", "-qAt", "--no-password", "--set=ON_ERROR_STOP=1",
                      "--set=VERBOSITY=verbose", "-h", str(lab.socket), "-U", role, "-d", DATABASE],
                     stdin=body, role=role)
    states = re.findall(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5}):", result.stderr)
    if error is not None:
        if not result.returncode or error not in states:
            raise RuntimeError("Unexpected retention SQLSTATE: " + ",".join(states))
        return []
    if result.returncode:
        raise RuntimeError("Retention reader failed: " + ",".join(states))
    return result.stdout.strip().splitlines()


def plan_snapshot(rows):
    """Lab bridge only. Database service identity is not human approval."""
    if len(rows) != 1:
        raise RuntimeError("Missing or ambiguous inventory")
    raw = json.loads(rows[0])
    if (set(raw) != {"tenant", "policy", "inventory", "snapshot_complete", "review_authorized"}
            or raw["snapshot_complete"] is not True or raw["review_authorized"] is not False):
        raise RuntimeError("Invalid read-only snapshot")
    policy = Policy(raw["tenant"], **raw["policy"])
    records = tuple(Revision(**{**r, "created_date": date.fromisoformat(r["created_date"]),
                                "last_date": date.fromisoformat(r["last_date"])}) for r in raw["inventory"])
    return plan_retention(policy, date(2027, 4, 1), records, inventory_complete=True, review_authorized=False)


def run(lab):
    a, b = "DEMO-A", "DEMO-B"
    for t, role in zip((a, b), ROLES):
        password = secrets.token_urlsafe(32)
        if not TOKEN.fullmatch(password):
            raise RuntimeError("Invalid generated credential")
        lab.credentials[role] = password
        lab.sql(BOOTSTRAP, f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; "
                f"INSERT INTO qrp_private.retention_reader_registry(tenant_id,db_login) VALUES ('{t}','{role}');")
    def check(label, ok):
        if not ok:
            raise RuntimeError("IND34C2A_" + label + " failed")
        lab.passed += 1
        print("IND34C2A_" + label + "=PASS", flush=True)
    def fixture(t, statement, expected):
        lab.sql(BOOTSTRAP, tx(t, statement), expected=[expected])
    def snapshot(t, role=None):
        return read_sql(lab, role or ROLES[(a,b).index(t)], tx(t, READ))
    def pol(expected, days=30):
        return f"SELECT qrp_doc33.append_fixture_policy({expected},{days},60,90)"
    def hold(record, expected, state):
        return f"SELECT qrp_doc33.append_fixture_hold('{ident('R',record)}',{expected},'{state}')"
    for t in (a,b):
        fixture(t, create(1,1), "created")
        fixture(t, decide(1,1,"doc-reject",1,2), "committed")
    fixture(a, create(2,3), "created")
    check("MISSING_POLICY", snapshot(a)==[])
    check("FORCED_RLS", lab.sql(BOOTSTRAP,"SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='qrp_doc33' AND c.relname IN ('retention_policies','retention_holds') AND c.relrowsecurity AND c.relforcerowsecurity;")==["2"])
    fixture(a, pol(0), "appended")
    fixture(b, pol(0,45), "appended")
    check("TENANT_A_TWO_ROWS", len(json.loads(snapshot(a)[0])["inventory"])==2)
    check("TENANT_B_ONE_ROW", len(json.loads(snapshot(b)[0])["inventory"])==1)
    check("CROSS_CONTEXT_DENIED", snapshot(b,ROLES[0])==[] and snapshot(a,ROLES[1])==[])
    check("MISSING_CONTEXT_DENIED", read_sql(lab,ROLES[0],READ+";")==[])
    check("UNKNOWN_HOLD_DEFAULT", json.loads(snapshot(a)[0])["inventory"][0]["hold"]=="unknown")
    fixture(a,hold(1,0,"active"),"appended")
    check("ACTIVE_HOLD_VISIBLE", plan_snapshot(snapshot(a)).decisions[0].status=="retained_hold")
    fixture(a,hold(1,0,"clear"),"denied")
    fixture(b,hold(2,0,"active"),"denied")
    fixture(a,hold(1,1,"clear"),"appended")
    lab.sql(BOOTSTRAP,tx(a,hold(1,2,"active"),rollback=True),expected=["appended"])
    check("HOLD_ROLLBACK_PRESERVED", json.loads(snapshot(a)[0])["inventory"][0]["hold"]=="clear")
    check("CLEAR_NOT_AUTHORIZATION", plan_snapshot(snapshot(a)).decisions[0].status=="retained_unauthorized")
    check("OTHER_TENANT_HOLD_ISOLATED", plan_snapshot(snapshot(b)).decisions[0].status=="retained_hold")
    fixture(a,pol(0),"denied")
    fixture(a,pol(1,0),"denied")
    barrier=Barrier(2)
    def race(days):
        barrier.wait(timeout=10)
        return lab.sql(BOOTSTRAP,tx(a,pol(1,days)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(race,(31,32)))
    check("CONCURRENT_POLICY_ONE_APPEND", sorted(results)==[["appended"],["denied"]])
    barrier=Barrier(2)
    def race_hold(state):
        barrier.wait(timeout=10)
        return lab.sql(BOOTSTRAP,tx(a,hold(1,2,state)))
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(race_hold,("active","unknown")))
    check("CONCURRENT_HOLD_ONE_APPEND",sorted(results)==[["appended"],["denied"]])
    check("POLICY_ISOLATED_VERSION", json.loads(snapshot(a)[0])["policy"]["version"]==2
          and json.loads(snapshot(b)[0])["policy"]["version"]==1)
    check("HOLD_HISTORY_PRESERVED",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.retention_holds;")==["3"])
    check("POLICY_HISTORY_PRESERVED",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.retention_policies;")==["3"])
    for label, statement in (("DIRECT_SELECT","SELECT * FROM qrp_doc33.retention_policies"),
                             ("DIRECT_DELETE","DELETE FROM qrp_doc33.retention_holds"),
                             ("DIRECT_UPDATE","UPDATE qrp_doc33.retention_holds SET hold_state='clear'"),
                             ("DIRECT_REVISION","SELECT * FROM qrp_doc33.revisions"),
                             ("FIXTURE_WRITE",pol(2)),("FIXTURE_HOLD",hold(1,3,"clear")),
                             ("ROLE_SWITCH","SET ROLE qrp_retention_b")):
        read_sql(lab,ROLES[0],tx(a,statement),error="42501")
        check(label,True)
    lab.check("IND34C2A_RUNTIME_NO_READER", RUNTIME[0], tx(a,READ), error="42501")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.retention_reader_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("REVOKED_READER_DENIED",snapshot(a)==[])
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-B';")
    check("SUSPENDED_TENANT_DENIED",snapshot(b)==[])
    check("DOCUMENTS_PRESERVED",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.revisions;")==["3"])
    check("RECEIPTS_PRESERVED",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.receipts;")==["2"])
    print("IND34C2A_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp34c2a-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            lab.check("IND34C2A_MIGRATION_GUARD",BOOTSTRAP,C2A.read_text(),error="P0001")
            lab.sql(BOOTSTRAP,"SET qualityrpa.ind34c2_disposable='yes';\n"+C2A.read_text())
            run(lab)
        finally:
            lab.stop()
    print("IND34C2A_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("IND34C2A failed: "+str(exc) if isinstance(exc,RuntimeError) else "IND34C2A failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
