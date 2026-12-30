"""D2 read-only recovery against disposable PostgreSQL; no real operations."""
import base64
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_execution import Approval
from app.quality_review import INTENT, TTL
from app.quality_approval_proof import Signer, SignedApprovalWriter, canonical
from app.quality_reconciliation import Receipt, ReconciliationStore, initialize_reconciliation
from app.secret_vault import KeyRing, key_id
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3
from scripts.ci_quality_approval_proof import D1, SocketProofTransport
from scripts.ci_quality_target import SocketTargetReader


class SocketReceiptReader:
    def __init__(self,lab):
        self.lab=lab
        self.calls=0

    def read_receipt(self,tenant,intent):
        if type(tenant) is not str or tenant not in ("DEMO-A","DEMO-B") or type(intent) is not str or not INTENT.fullmatch(intent):
            raise Unavailable()
        role={"DEMO-A":RUNTIME[0],"DEMO-B":RUNTIME[1]}[tenant]
        self.calls+=1
        # One consistent read-only snapshot for tenant authorization and receipt.
        sql=(f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL qualityrpa.tenant='{tenant}'; "
             "SET LOCAL statement_timeout='5s'; "
             "SELECT session_user||':'||current_setting('transaction_read_only')||':'||current_setting('row_security')||':'||coalesce(qrp_private.authorized_tenant(),'denied'); "
             "SELECT tenant_id||':'||record_id||':'||intent_id||':'||identity_instance||':'||acceptance_tag||':'||author_id||':'||reviewer_id||':'||from_version||':'||to_version||':'||to_state "
             f"FROM qrp_transition.approvals WHERE tenant_id='{tenant}' AND intent_id='{intent}'; COMMIT;")
        rows=self.lab.sql(role,sql)
        if not isinstance(rows,list) or not rows or rows[0]!=role+":on:on:"+tenant or len(rows)>2:
            raise Unavailable()
        if len(rows)==1:
            return None
        parts=rows[1].split(":")
        if len(parts)!=10 or parts[7]!="1" or parts[8]!="2" or parts[9]!="vigente":
            raise Unavailable()
        binding=Approval(*parts[:7],1)
        canonical(binding,1)
        if binding.tenant!=tenant or binding.intent!=intent:
            raise Unavailable()
        return Receipt(binding,2,"vigente")


class FaultTransport:
    def __init__(self,transport):
        self.transport=transport
        self.mode=None
        self.calls=0

    def submit(self,proof):
        self.calls+=1
        if self.mode=="before":
            raise RuntimeError("fixture disconnect before dispatch")
        result=self.transport.submit(proof)
        if self.mode=="after":
            raise RuntimeError("fixture disconnect after commit response")
        return result


class AuditFaultStore(ReconciliationStore):
    fail_result_audit=False

    def _audit(self,db,now,tenant,user,event):
        if self.fail_result_audit and event.startswith("q32c3:committed:"):
            raise Unavailable()
        return super()._audit(db,now,tenant,user,event)


def run(lab,root):
    keys={t:secrets.token_bytes(32) for t in ("DEMO-A","DEMO-B")}
    for tenant,key in keys.items():
        lab.sql(BOOTSTRAP,f"INSERT INTO qrp_private.approval_keys(tenant_id,secret_key) VALUES ('{tenant}',decode('{key.hex()}','hex'));")
    transport=FaultTransport(SocketProofTransport(lab))
    writer=SignedApprovalWriter(Signer(keys),transport)
    reader=SocketReceiptReader(lab)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_reconciliation(path,mfa,ring,key_id(vault),audit)
    now=1800000000

    def reopen(checkpoint):
        return AuditFaultStore(path,mfa,ring,audit,checkpoint,reader=SocketTargetReader(lab),
                               writer=writer,receipt_reader=reader,clock=lambda:now)

    store=reopen(anchor)
    accounts={}
    docs=["DEMO-R-"+f"{n:032x}" for n in range(1,5)]

    def account(tenant,name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        enrol=store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(enrol.manual_seed)
        store.activate(tenant,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(tenant,name,password,totp_at(seed,now//STEP)),seed

    for tenant,role in zip(("DEMO-A","DEMO-B"),RUNTIME):
        store.register_tenant(tenant)
        accounts[tenant]=(account(tenant,"DEMO-AUTHOR","analista"),account(tenant,"DEMO-REVIEWER","gestor"))
        for n,record in enumerate(docs):
            lab.sql(role,f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; INSERT INTO qrp_quality.records(tenant_id,kind,record_id,operation_id) VALUES ('{tenant}','document','{record}','DEMO-E-{n:032x}'); COMMIT;")
            lab.sql(BOOTSTRAP,f"INSERT INTO qrp_transition.document_authors(tenant_id,record_id,author_id) VALUES ('{tenant}','{record}','DEMO-AUTHOR');")

    def reviewed(tenant,record,decision="accepted"):
        nonlocal now
        (author,_),(reviewer,seed)=accounts[tenant]
        intent=store.request_review(author,"doc-approve",record,1)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,intent,decision,True,totp_at(seed,now//STEP))
        return intent,reviewer

    count=0
    def check(label,fn,error=None):
        nonlocal count
        try:
            result=fn()
            if error or result is False:
                raise RuntimeError(label+" failed")
        except (Forbidden,Unavailable) as exc:
            if not error or not isinstance(exc,error):
                raise RuntimeError(label+" failed") from None
        count+=1
        print(label+"=PASS",flush=True)

    before,ar=reviewed("DEMO-A",docs[0])
    transport.mode="before"
    check("D2_LOST_BEFORE_DISPATCH",lambda:store.execute_document(ar,before),Unavailable)
    check("D2_ABSENCE_NOT_ROLLBACK",lambda:store.reconcile_document(ar,before)["rollback_confirmado"] is False)
    check("D2_NOT_OBSERVED",lambda:store.reconcile_document(ar,before)["reconciliacao_sintetica"]=="not_observed")
    after,ar=reviewed("DEMO-A",docs[1])
    transport.mode="after"
    check("D2_LOST_AFTER_COMMIT",lambda:store.execute_document(ar,after),Unavailable)
    check("D2_RECEIPT_CONFIRMED",lambda:store.reconcile_document(ar,after)["reconciliacao_sintetica"]=="confirmed")
    fault,ar=reviewed("DEMO-A",docs[2])
    transport.mode=None
    store.fail_result_audit=True
    old=store.checkpoint
    check("D2_AUDIT_FAILURE_AFTER_PG_COMMIT",lambda:store.execute_document(ar,fault),Unavailable)
    check("D2_SQLITE_CHECKPOINT_PRESERVED",lambda:store.checkpoint==old)
    store=reopen(old)
    check("D2_REOPEN_RECEIPT_CONFIRMED",lambda:store.reconcile_document(ar,fault)["reconciliacao_sintetica"]=="confirmed")
    bid,br=reviewed("DEMO-B",docs[1])
    check("D2_B_COMMIT",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    check("D2_B_RECEIPT_CONFIRMED",lambda:store.reconcile_document(br,bid)["reconciliacao_sintetica"]=="confirmed")
    n=reader.calls
    check("D2_CROSS_TENANT_DENIED",lambda:store.reconcile_document(br,after),Forbidden)
    check("D2_AUTHOR_DENIED",lambda:store.reconcile_document(accounts["DEMO-A"][0][0],after),Forbidden)
    check("D2_UNAUTHORIZED_NO_QUERY",lambda:reader.calls==n)
    rejected,ar=reviewed("DEMO-A",docs[3],"rejected")
    check("D2_REJECTED_DENIED",lambda:store.reconcile_document(ar,rejected),Forbidden)

    # Expiry does not grant write authorization: reviewer session remains live.
    now+=TTL
    sent=transport.calls
    check("D2_EXPIRED_WRITE_DENIED",lambda:store.execute_document(ar,after),Forbidden)
    check("D2_EXPIRED_READ_CONFIRMED",lambda:store.reconcile_document(ar,after)["reconciliacao_sintetica"]=="confirmed")
    check("D2_RECONCILIATION_NO_REDISPATCH",lambda:transport.calls==sent)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("D2_PG_SUSPENSION_UNAVAILABLE",lambda:store.reconcile_document(ar,after),Unavailable)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=true WHERE tenant_id='DEMO-A';")
    tx="BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "
    lab.check("D2_A_EXACTLY_TWO_RECEIPTS",RUNTIME[0],tx+"SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["2"])
    lab.check("D2_B_EXACTLY_ONE_RECEIPT",RUNTIME[1],"BEGIN; SET LOCAL qualityrpa.tenant='DEMO-B'; SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["1"])
    # Simulate privileged loss of a previously observed receipt (not a runtime permission).
    lab.sql(BOOTSTRAP,f"DELETE FROM qrp_transition.approvals WHERE tenant_id='DEMO-A' AND intent_id='{after}';")
    check("D2_CONFIRMED_RECEIPT_LOSS_UNAVAILABLE",lambda:store.reconcile_document(ar,after),Unavailable)
    check("D2_SIGNED_HISTORY_INTEGRITY",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32D2_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32d2-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (("ind32b",MIGRATION),("ind32c3",C3),("ind32d1",D1)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32D2_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32D2 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
