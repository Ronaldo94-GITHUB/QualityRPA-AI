"""IND32-D6 genuine local PG with separate one-shot worker processes."""
import base64
from dataclasses import asdict,replace
from pathlib import Path
import os
import secrets
import subprocess
import sys
import tempfile

from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_execution import Approval
from app.quality_approval_proof import SignedApprovalWriter
from app.quality_versioned_proof import KeyVersion
from app.quality_reconciliation import ReconciliationStore,initialize_reconciliation
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,Lab,pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3
from scripts.ci_quality_approval_proof import D1
from scripts.ci_quality_versioned_proof import D3
from scripts.ci_quality_scoped_roles import D4,READERS
from scripts.ci_quality_process_boundary import ProcessSigner,ProcessService,invoke


def run(lab,root):
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
    docs=["DEMO-R-"+f"{n:032x}" for n in range(1,4)]
    for tenant,role in zip(keys,RUNTIME):
        lab.sql(BOOTSTRAP,f"SELECT qrp_private.rotate_approval_key('{tenant}',0,decode('{keys[tenant].key.hex()}','hex'));",expected=["1"])
        for n,record in enumerate(docs):
            lab.sql(role,f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; INSERT INTO qrp_quality.records(tenant_id,kind,record_id,operation_id) VALUES ('{tenant}','document','{record}','DEMO-E-{n:032x}'); COMMIT;")
            lab.sql(BOOTSTRAP,f"INSERT INTO qrp_transition.document_authors(tenant_id,record_id,author_id) VALUES ('{tenant}','{record}','DEMO-AUTHOR');")
    lab.sql(BOOTSTRAP,"SET qualityrpa.ind32d4_disposable='yes';\n"+D4.read_text(encoding="utf-8"))
    read_keys={t:secrets.token_urlsafe(32) for t in keys}
    write_keys={t:lab.credentials[r] for t,r in zip(keys,RUNTIME)}
    for tenant,role in zip(keys,READERS):
        password=read_keys[tenant]
        if not TOKEN.fullmatch(password):
            raise Unavailable()
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    signer=ProcessSigner(keys)
    transport=ProcessService(lab.bins,lab.socket,"execute",write_keys)
    reader=ProcessService(lab.bins,lab.socket,"read",read_keys)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_reconciliation(path,mfa,ring,key_id(vault),audit)
    now=1800000000
    store=ReconciliationStore(path,mfa,ring,audit,anchor,reader=None,
        writer=SignedApprovalWriter(signer,transport),receipt_reader=reader,clock=lambda:now)
    accounts={}
    def account(tenant,name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        enrol=store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(enrol.manual_seed)
        store.activate(tenant,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(tenant,name,password,totp_at(seed,now//STEP)),seed

    for tenant in keys:
        store.register_tenant(tenant)
        accounts[tenant]=(account(tenant,"DEMO-AUTHOR","analista"),account(tenant,"DEMO-REVIEWER","gestor"))

    def approved(tenant,record):
        nonlocal now
        (author,_),(reviewer,seed)=accounts[tenant]
        i=store.request_review(author,"doc-approve",record,1)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,i,"accepted",True,totp_at(seed,now//STEP))
        return i,reviewer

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

    aid,ar=approved("DEMO-A",docs[0])
    bid,br=approved("DEMO-B",docs[0])
    check("D6_A_MFA_SIGN_EXECUTE",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="committed")
    check("D6_B_MFA_SIGN_EXECUTE",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    check("D6_A_PROCESS_RECEIPT",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("D6_B_PROCESS_RECEIPT",lambda:store.reconcile_document(br,bid)["reconciliacao_sintetica"]=="confirmed")
    check("D6_PROCESS_REPLAY",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    check("D6_CROSS_REVIEW_DENIED",lambda:store.reconcile_document(br,aid),Forbidden)

    # Database-only synthetic fixture; not a human approval.
    raw=Approval("DEMO-A",docs[1],secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
    p=signer.issue(raw)
    check("D6_TAMPERED_MAC_DENIED",lambda:transport.submit(replace(p,mac=("0" if p.mac[0]!="0" else "1")+p.mac[1:]))=="denied")
    check("D6_CROSS_TENANT_PROOF_DENIED",lambda:transport.submit(replace(p,approval=replace(raw,tenant="DEMO-B")))=="denied")
    check("D6_READER_CANNOT_DISPATCH",lambda:reader.submit(p),Unavailable)
    check("D6_WRITER_CANNOT_READ",lambda:transport.read_receipt("DEMO-A",aid),Unavailable)
    wrong=ProcessService(lab.bins,lab.socket,"execute",read_keys)
    check("D6_READER_PASSWORD_CANNOT_EXECUTE",lambda:wrong.submit(p),Unavailable)
    wrong_read=ProcessService(lab.bins,lab.socket,"read",write_keys)
    check("D6_WRITER_PASSWORD_CANNOT_READ",lambda:wrong_read.read_receipt("DEMO-A",aid),Unavailable)
    connection={"bins":str(lab.bins),"socket":str(lab.socket),"password":write_keys["DEMO-A"]}
    check("D6_EXECUTOR_REJECTS_SIGNING_KEY",lambda:invoke("execute",{"proof":asdict(p),"connection":connection,"key":keys["DEMO-A"].key.hex()}),Unavailable)
    check("D6_SIGNER_REJECTS_DB_CREDENTIAL",lambda:invoke("sign",{"approval":asdict(raw),"version":1,"key":keys["DEMO-A"].key.hex(),"connection":connection}),Unavailable)
    check("D6_EXTERNAL_SOCKET_REFUSED",lambda:invoke("execute",{"proof":asdict(p),"connection":{**connection,"socket":"/var/run/postgresql"}}),Unavailable)
    check("D6_UNKNOWN_RECEIPT_ABSENT",lambda:reader.read_receipt("DEMO-A",raw.intent) is None)
    lab.check("D6_NO_SIDE_EFFECT_ON_FAILURE",BOOTSTRAP,"SELECT count(*) FROM qrp_transition.approvals;",expected=["2"])
    check("D6_VALID_PROCESS_FIXTURE",lambda:transport.submit(signer.issue(raw))=="committed")
    lab.sql(BOOTSTRAP,"SELECT qrp_private.revoke_approval_key('DEMO-A',1);",expected=["t"])
    check("D6_REVOKED_SIGNER_DENIED",lambda:transport.submit(signer.issue(raw))=="denied")
    check("D6_RECEIPT_SURVIVES_REVOCATION",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("D6_B_UNAFFECTED",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="replay")
    lab.check("D6_EXACT_RECEIPT_COUNT",BOOTSTRAP,"SELECT count(*) FROM qrp_transition.approvals;",expected=["3"])
    check("D6_SIGNED_AUDIT",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32D6_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32d6-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (("ind32b",MIGRATION),("ind32c3",C3),("ind32d1",D1),("ind32d3",D3)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32D6_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32D6 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
