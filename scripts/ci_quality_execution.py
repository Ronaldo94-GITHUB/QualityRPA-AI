"""Real C3 local-only lab; no external database or operational routes."""
import base64
from dataclasses import replace
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

from app.identity import Forbidden, Unavailable, _validate_demo
from app.identity_mfa import STEP, totp_at
from app.quality_review import INTENT, RECORD
from app.quality_execution import Approval, QualityExecutionStore, initialize_quality_execution
from app.secret_vault import KeyRing, key_id
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_target import SocketTargetReader

C3 = Path(__file__).resolve().parents[1] / "db/ind32c3/001_document_approval.sql"


class SocketApprovalWriter:
    def __init__(self, lab):
        self.lab = lab

    @staticmethod
    def statement(a):
        if type(a) is not Approval or a.tenant not in ("DEMO-A", "DEMO-B"):
            raise Unavailable()
        for value, pattern in ((a.record, RECORD), (a.intent, INTENT), (a.instance, INTENT),
                               (a.tag, re.compile(r"[a-f0-9]{64}"))):
            if type(value) is not str or not pattern.fullmatch(value):
                raise Unavailable()
        for value in (a.author, a.reviewer):
            _validate_demo(value)
        if type(a.version) is not int or a.version != 1:
            raise Unavailable()
        # Only closed synthetic ASCII values; no raw SQL from callers.
        args = ",".join("'" + x + "'" for x in (a.record,a.intent,a.instance,a.tag,a.author,a.reviewer))
        return "SELECT qrp_transition.approve_document(" + args + ",1);"

    def apply(self, a):
        statement = self.statement(a)
        role = {"DEMO-A": RUNTIME[0], "DEMO-B": RUNTIME[1]}[a.tenant]
        rows = self.lab.sql(role, f"BEGIN; SET LOCAL qualityrpa.tenant='{a.tenant}'; "
                            "SET LOCAL statement_timeout='5s'; " + statement + " COMMIT;")
        if rows not in (["committed"], ["replay"], ["denied"]):
            raise Unavailable()
        return rows[0]


def run(lab, root):
    writer = SocketApprovalWriter(lab)
    reader = SocketTargetReader(lab)
    mfa, audit, vault = (secrets.token_bytes(32) for _ in range(3))
    ring = KeyRing([vault])
    path = Path(root) / "identity.sqlite"
    anchor = initialize_quality_execution(path, mfa, ring, key_id(vault), audit)
    now = 1800000000
    store = QualityExecutionStore(path,mfa,ring,audit,anchor,reader=reader,writer=writer,clock=lambda:now)
    accounts = {}
    docs = ["DEMO-R-" + f"{n:032x}" for n in range(1,7)]

    def account(tenant, name, role):
        nonlocal now
        password = secrets.token_urlsafe(32)
        enrol = store.provision(tenant,name,role,password,("auditorias-qualidade","nao-conformidades"))
        seed = base64.b32decode(enrol.manual_seed)
        store.activate(tenant,name,password,totp_at(seed,now//STEP))
        now += STEP
        return store.login(tenant,name,password,totp_at(seed,now//STEP)),seed

    for tenant, role in zip(("DEMO-A","DEMO-B"), RUNTIME):
        store.register_tenant(tenant)
        accounts[tenant] = (account(tenant,"DEMO-AUTHOR","analista"),account(tenant,"DEMO-REVIEWER","gestor"))
        for n, record in enumerate(docs):
            lab.sql(role, f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; INSERT INTO qrp_quality.records"
                    f"(tenant_id,kind,record_id,operation_id) VALUES ('{tenant}','document','{record}','DEMO-E-{n:032x}'); COMMIT;")
            author = "DEMO-OTHER" if n == 4 else "DEMO-AUTHOR"
            lab.sql(BOOTSTRAP,f"INSERT INTO qrp_transition.document_authors(tenant_id,record_id,author_id) VALUES ('{tenant}','{record}','{author}');")

    def reviewed(tenant, record, code="doc-approve", decision="accepted", version=1):
        nonlocal now
        (author,_),(reviewer,seed)=accounts[tenant]
        intent=store.request_review(author,code,record,version)["intencao_demo"]
        now += STEP
        store.decide_review(reviewer,intent,decision,True,totp_at(seed,now//STEP))
        return intent,reviewer

    count=0
    def check(label, fn, error=None):
        nonlocal count
        try:
            result=fn()
            if error or result is False:
                raise RuntimeError(label+" failed")
        except (Forbidden,Unavailable) as exc:
            if not error or not isinstance(exc,error):
                raise RuntimeError(label+" failed") from None
        print(label+"=PASS",flush=True)
        count+=1

    aid,ar=reviewed("DEMO-A",docs[0])
    bid,br=reviewed("DEMO-B",docs[0])
    check("C3_A_COMMIT",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="committed")
    check("C3_A_REPLAY",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    check("C3_B_CROSS_INTENT_DENIED",lambda:store.execute_document(br,aid),Forbidden)
    check("C3_B_SAME_RECORD_COMMIT",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    rejected,ar=reviewed("DEMO-A",docs[1],decision="rejected")
    check("C3_REJECTED_DENIED",lambda:store.execute_document(ar,rejected),Forbidden)
    unsupported,ar=reviewed("DEMO-A",docs[2],code="doc-reject")
    check("C3_UNSUPPORTED_DENIED",lambda:store.execute_document(ar,unsupported),Forbidden)
    stale,ar=reviewed("DEMO-A",docs[3],version=2)
    check("C3_WRONG_VERSION_DENIED",lambda:store.execute_document(ar,stale),Forbidden)
    wrong,ar=reviewed("DEMO-A",docs[4])
    check("C3_AUTHOR_MISMATCH_DENIED",lambda:store.execute_document(ar,wrong),Forbidden)
    check("C3_INDEPENDENT_AUTHOR_DENIED",lambda:store.execute_document(accounts["DEMO-A"][0][0],aid),Forbidden)
    # Isolated SQL fixture (not a human approval): rollback then concurrency.
    raw=Approval("DEMO-A",docs[5],secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
    tx="BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "
    stmt=writer.statement(raw)
    lab.check("C3_ROLLBACK",RUNTIME[0],tx+stmt+" ROLLBACK;",expected=["committed"])
    lab.check("C3_ROLLBACK_NO_EVENT",RUNTIME[0],tx+f"SELECT count(*) FROM qrp_transition.approvals WHERE record_id='{docs[5]}'; COMMIT;",expected=["0"])
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(writer.apply,[raw,raw]))
    check("C3_CONCURRENT_REPLAY",lambda:sorted(results)==["committed","replay"])
    check("C3_CHANGED_BINDING_DENIED",lambda:writer.apply(replace(raw,tag=secrets.token_hex(32)))=="denied")
    check("C3_SECOND_INTENT_DENIED",lambda:writer.apply(replace(raw,intent=secrets.token_hex(16)))=="denied")
    lab.check("C3_FORGED_TENANT_DENIED",RUNTIME[1],tx+stmt+" COMMIT;",expected=["denied"])
    lab.check("C3_UNMAPPED_EXECUTE_DENIED",RUNTIME[2],tx+stmt+" COMMIT;",error="42501")
    lab.check("C3_DIRECT_MUTATION_DENIED",RUNTIME[0],tx+"UPDATE qrp_transition.approvals SET reviewer_id='DEMO-OTHER'; COMMIT;",error="42501")
    lab.check("C3_DIRECT_INSERT_DENIED",RUNTIME[0],tx+"INSERT INTO qrp_transition.approvals DEFAULT VALUES; COMMIT;",error="42501")
    lab.check("C3_A_RECEIPTS",RUNTIME[0],tx+"SELECT count(*),min(to_version),min(to_state) FROM qrp_transition.approvals; COMMIT;",expected=["2|2|vigente"])
    lab.check("C3_A_STATE_PROJECTION",RUNTIME[0],tx+f"SELECT version,state FROM qrp_transition.document_state WHERE record_id='{docs[0]}'; SELECT version,state FROM qrp_transition.document_state WHERE record_id='{docs[1]}'; COMMIT;",expected=["2|vigente","1|rascunho"])
    lab.check("C3_FORGED_STATE_HIDDEN",RUNTIME[1],tx+"SELECT count(*) FROM qrp_transition.document_state; COMMIT;",expected=["0"])
    lab.check("C3_B_RECEIPTS",RUNTIME[1],"BEGIN; SET LOCAL qualityrpa.tenant='DEMO-B'; SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["1"])
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("C3_SUSPENDED_DENIED",lambda:store.execute_document(ar,aid),Forbidden)
    check("C3_SIGNED_AUDIT",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32C3_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32c3-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            lab.sql(BOOTSTRAP,"SET qualityrpa.ind32b_disposable='yes';\n"+MIGRATION.read_text(encoding="utf-8"))
            lab.sql(BOOTSTRAP,"SET qualityrpa.ind32c3_disposable='yes';\n"+C3.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32C3_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32C3 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
