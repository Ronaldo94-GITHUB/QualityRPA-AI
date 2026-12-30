"""Disposable PostgreSQL proof verification and real MFA path, not deployment."""
import base64
from dataclasses import replace
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile
import time

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_execution import Approval, QualityExecutionStore, initialize_quality_execution
from app.quality_approval_proof import Proof, Signer, SignedApprovalWriter, canonical
from app.secret_vault import KeyRing, key_id
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3, SocketApprovalWriter
from scripts.ci_quality_target import SocketTargetReader

D1 = Path(__file__).resolve().parents[1] / "db/ind32d1/001_signed_approval.sql"


class SocketProofTransport:
    """Holds only synthetic DB transport, not signer credentials."""

    def __init__(self, lab):
        self.lab = lab

    @staticmethod
    def statement(proof):
        if type(proof) is not Proof or type(proof.mac) is not str or not re.fullmatch(r"[a-f0-9]{64}",proof.mac):
            raise Unavailable()
        a=proof.approval
        canonical(a,proof.expires)
        args=",".join("'" + x + "'" for x in (a.record,a.intent,a.instance,a.tag,a.author,a.reviewer))
        return "SELECT qrp_transition.approve_signed_document("+args+",1,"+str(proof.expires)+",'"+proof.mac+"');"

    def submit(self, proof):
        statement=self.statement(proof)
        tenant=proof.approval.tenant
        role={"DEMO-A":RUNTIME[0],"DEMO-B":RUNTIME[1]}[tenant]
        rows=self.lab.sql(role,f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; SET LOCAL statement_timeout='5s'; "+statement+" COMMIT;")
        if rows not in (["committed"],["replay"],["denied"]):
            raise Unavailable()
        return rows[0]


def run(lab, root):
    keys={t:secrets.token_bytes(32) for t in ("DEMO-A","DEMO-B")}
    for tenant,key in keys.items():
        lab.sql(BOOTSTRAP,f"INSERT INTO qrp_private.approval_keys(tenant_id,secret_key) VALUES ('{tenant}',decode('{key.hex()}','hex'));")
    signer=Signer(keys)
    transport=SocketProofTransport(lab)
    writer=SignedApprovalWriter(signer,transport)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_quality_execution(path,mfa,ring,key_id(vault),audit)
    now=1800000000
    store=QualityExecutionStore(path,mfa,ring,audit,anchor,reader=SocketTargetReader(lab),writer=writer,clock=lambda:now)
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
        print(label+"=PASS",flush=True)
        count+=1

    aid,ar=reviewed("DEMO-A",docs[0])
    bid,br=reviewed("DEMO-B",docs[0])
    check("D1_MFA_A_COMMIT",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="committed")
    check("D1_MFA_A_REPLAY",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    check("D1_MFA_B_COMMIT",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    check("D1_OTHER_TENANT_INTENT_DENIED",lambda:store.execute_document(br,aid),Forbidden)
    reject,ar=reviewed("DEMO-A",docs[1],"rejected")
    check("D1_REJECTED_INTENT_DENIED",lambda:store.execute_document(ar,reject),Forbidden)

    # Deliberate synthetic SQL-level fixture, no human-authentication claim.
    raw=Approval("DEMO-A",docs[2],secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
    proof=signer.issue(raw)
    def denied(p):
        return transport.submit(p)=="denied"

    check("D1_BAD_MAC_DENIED",lambda:denied(replace(proof,mac=("0" if proof.mac[0]!="0" else "1")+proof.mac[1:])))
    check("D1_RECORD_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,record=docs[3]))))
    check("D1_INTENT_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,intent=secrets.token_hex(16)))))
    check("D1_INSTANCE_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,instance=secrets.token_hex(16)))))
    check("D1_ACCEPTANCE_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,tag=secrets.token_hex(32)))))
    check("D1_AUTHOR_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,author="DEMO-OTHER"))))
    check("D1_REVIEWER_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,reviewer="DEMO-OTHER"))))
    check("D1_TENANT_TAMPER_DENIED",lambda:denied(replace(proof,approval=replace(raw,tenant="DEMO-B"))))
    check("D1_EXPIRY_TAMPER_DENIED",lambda:denied(replace(proof,expires=proof.expires-1)))
    check("D1_EXPIRED_PROOF_DENIED",lambda:denied(Signer(keys,clock=lambda:time.time()-30).issue(raw)))
    check("D1_FUTURE_PROOF_DENIED",lambda:denied(Signer(keys,clock=lambda:time.time()+60).issue(raw)))
    wrongkeys={"DEMO-A":keys["DEMO-B"],"DEMO-B":keys["DEMO-A"]}
    check("D1_WRONG_KEY_DENIED",lambda:denied(Signer(wrongkeys).issue(raw)))
    tx="BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "
    lab.check("D1_UNSIGNED_FUNCTION_DENIED",RUNTIME[0],tx+SocketApprovalWriter.statement(raw)+" COMMIT;",error="42501")
    lab.check("D1_KEY_READ_DENIED",RUNTIME[0],tx+"SELECT secret_key FROM qrp_private.approval_keys; COMMIT;",error="42501")
    lab.check("D1_KEY_WRITE_DENIED",RUNTIME[0],tx+"UPDATE qrp_private.approval_keys SET enabled=false; COMMIT;",error="42501")
    lab.check("D1_FORGED_CONTEXT_DENIED",RUNTIME[1],tx+transport.statement(proof)+" COMMIT;",expected=["denied"])
    lab.check("D1_UNMAPPED_EXECUTE_DENIED",RUNTIME[2],tx+transport.statement(proof)+" COMMIT;",error="42501")
    lab.check("D1_NO_TAMPER_SIDE_EFFECT",RUNTIME[0],tx+"SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["1"])
    check("D1_VALID_FIXTURE_COMMIT",lambda:transport.submit(signer.issue(raw))=="committed")
    check("D1_VALID_FIXTURE_REPLAY",lambda:transport.submit(signer.issue(raw))=="replay")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.approval_keys SET enabled=false WHERE tenant_id='DEMO-A';")
    check("D1_DISABLED_KEY_DENIED",lambda:denied(signer.issue(raw)))
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.approval_keys SET enabled=true WHERE tenant_id='DEMO-A';")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("D1_SUSPENDED_TENANT_DENIED",lambda:denied(signer.issue(raw)))
    lab.check("D1_B_PRESERVED",RUNTIME[1],"BEGIN; SET LOCAL qualityrpa.tenant='DEMO-B'; SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["1"])
    check("D1_IDENTITY_CHAIN",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32D1_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32d1-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (("ind32b",MIGRATION),("ind32c3",C3),("ind32d1",D1)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32D1_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32D1 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
