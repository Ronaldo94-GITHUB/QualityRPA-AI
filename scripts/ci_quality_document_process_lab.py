"""IND33-D1 genuine PG using one-shot document-specific worker processes."""
import base64
from dataclasses import asdict,replace
from pathlib import Path
import os
import secrets
import sys
import tempfile
import time

from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_document_lifecycle import Review
from app.quality_document_reconciliation import DocumentReconciliationStore,initialize_document_reconciliation
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,Lab,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import READERS
from scripts.ci_quality_signed_families import B2
from scripts.ci_quality_family_receipts import C2
from scripts.ci_quality_document_process import ProcessDocumentSigner,ProcessDocumentService,invoke


def run(lab,root):
    a,b=TENANTS
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
    read_keys={t:secrets.token_urlsafe(32) for t in TENANTS}
    write_keys={t:lab.credentials[r] for t,r in zip(TENANTS,RUNTIME)}
    for tenant,role in zip(TENANTS,READERS):
        key=keys[tenant]
        pw=read_keys[tenant]
        if not TOKEN.fullmatch(pw):
            raise RuntimeError("Invalid fixture credential")
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{tenant}',0,decode('{key.key.hex()}','hex'));",expected=["1"])
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{pw}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    def fixture(tenant,n):
        lab.sql(BOOTSTRAP,tx(tenant,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',n)}',1,"
                f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
                "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])
    for t in TENANTS:
        for n in (1,2,3):
            fixture(t,n)
    signer=ProcessDocumentSigner(keys)
    writer=ProcessDocumentService(lab.bins,lab.socket,"execute",write_keys)
    reader=ProcessDocumentService(lab.bins,lab.socket,"read",read_keys)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_document_reconciliation(path,mfa,ring,key_id(vault),audit)
    now=int(time.time())-11*STEP
    store=DocumentReconciliationStore(path,mfa,ring,audit,anchor,signer=signer,receipt_reader=reader,clock=lambda:now)

    def account(tenant,name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        enrol=store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(enrol.manual_seed)
        store.activate(tenant,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(tenant,name,password,totp_at(seed,now//STEP)),seed

    accounts={}
    for t in TENANTS:
        store.register_tenant(t)
        accounts[t]=(account(t,"DEMO-AUTHOR","analista"),account(t,"DEMO-REVIEWER","gestor"))
    def accepted(t,n,code,version):
        nonlocal now
        (author,_),(reviewer,seed)=accounts[t]
        intent=store.request_review(author,code,ident("R",n),version)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,intent,"accepted",True,totp_at(seed,now//STEP))
        return intent,reviewer

    intents=[accepted(a,1,"doc-approve",1),accepted(a,2,"doc-reject",1),
             accepted(a,1,"doc-obsolete",2),accepted(b,1,"doc-approve",1)]
    now=int(time.time())
    def check(label,fn,error=None):
        try:
            result=fn()
            if error or result is False:
                raise AssertionError()
        except (Forbidden,Unavailable) as exc:
            if error is None or not isinstance(exc,error):
                raise RuntimeError("D1_"+label+" failed") from None
        except AssertionError:
            raise RuntimeError("D1_"+label+" failed") from None
        lab.passed+=1
        print("D1_"+label+"=PASS",flush=True)

    proofs=[]
    for label,(intent,reviewer) in zip(("A_APPROVE","A_REJECT","A_OBSOLETE","B_APPROVE"),intents):
        now=int(time.time())
        p=store.prepare_document(reviewer,intent)
        proofs.append(p)
        check(label+"_MFA_PROCESS_EXECUTE",lambda:writer.submit(p)=="committed")
        check(label+"_PROCESS_READ",lambda:store.reconcile_document(reviewer,intent)["reconciliacao_sintetica"]=="confirmed")
    first=proofs[0]
    aid,ar=intents[0]
    bid,br=intents[3]
    now=int(time.time())
    check("HISTORICAL_CONFIRMATION",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("CROSS_TOKEN_DENIED",lambda:store.reconcile_document(br,aid),Forbidden)
    check("B_CANNOT_SEE_A_INTENT",lambda:reader.read_receipt(b,aid) is None)
    check("READER_CANNOT_SUBMIT",lambda:reader.submit(first),Unavailable)
    check("WRITER_CANNOT_READ",lambda:writer.read_receipt(a,aid),Unavailable)
    raw=Review(a,ident("R",3),"doc-approve",1,secrets.token_hex(16),secrets.token_hex(16),
               secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER","accepted")
    now=int(time.time())
    p=signer.issue(raw,now,now+20)
    check("MAC_TAMPER_DENIED",lambda:writer.submit(replace(p,mac=("0" if p.mac[0]!="0" else "1")+p.mac[1:]))=="denied")
    check("COMMAND_TAMPER_DENIED",lambda:writer.submit(replace(p,review=replace(raw,operation="doc-reject")))=="denied")
    wrong_writer=ProcessDocumentService(lab.bins,lab.socket,"execute",read_keys)
    wrong_reader=ProcessDocumentService(lab.bins,lab.socket,"read",write_keys)
    check("READER_PASSWORD_CANNOT_WRITE",lambda:wrong_writer.submit(p),Unavailable)
    check("WRITER_PASSWORD_CANNOT_READ",lambda:wrong_reader.read_receipt(a,aid),Unavailable)
    connection={"bins":str(lab.bins),"socket":str(lab.socket),"password":write_keys[a]}
    check("EXECUTOR_EXTRA_KEY_DENIED",lambda:invoke("execute",{"proof":asdict(p),"connection":connection,"key":keys[a].key.hex()}),Unavailable)
    check("SIGNER_EXTRA_PASSWORD_DENIED",lambda:invoke("sign",{"review":asdict(raw),"key_version":1,"key":keys[a].key.hex(),
          "issued":now,"deadline":now+20,"connection":connection}),Unavailable)
    check("EXTERNAL_SOCKET_DENIED",lambda:invoke("execute",{"proof":asdict(p),"connection":{**connection,"socket":"/var/run/postgresql"}}),Unavailable)
    lab.check("D1_NO_SIDE_EFFECT_ON_FAILURE",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;",expected=["4"])
    check("UNKNOWN_RECEIPT_ABSENT",lambda:reader.read_receipt(a,raw.intent) is None)
    lab.sql(BOOTSTRAP,"SELECT qrp_doc33.revoke_key('DEMO-A',1);",expected=["t"])
    now=int(time.time())
    check("REVOKED_PROCESS_KEY_DENIED",lambda:writer.submit(signer.issue(raw,now,now+20))=="denied")
    check("RECEIPT_AFTER_KEY_REVOCATION",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("B_UNAFFECTED",lambda:store.reconcile_document(br,bid)["reconciliacao_sintetica"]=="confirmed")
    lab.check("D1_EXACT_RECEIPTS",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;",expected=["4"])
    check("AUDIT_INTEGRITY",lambda:store.verify_integrity()==store.checkpoint)
    print("IND33D1_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp33d1-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND33D1_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND33D1 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND33D1 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
