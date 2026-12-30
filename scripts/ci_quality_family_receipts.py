"""IND33-C2: actual private PostgreSQL reconciliation; synthetic data only."""
import base64
from datetime import date
from pathlib import Path
import os
import secrets
import sys
import tempfile
import time

from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner
from app.quality_document_reconciliation import (DocumentReconciliationStore,FamilyReceipt,
    initialize_document_reconciliation,receipt_digest)
from app.quality_review import INTENT,NUMBER,TTL
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,Lab,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import READERS,ScopedSocket
from scripts.ci_quality_signed_families import B2,statement

C2=Path(__file__).resolve().parents[1]/"db/ind33c2/001_signed_receipt_reader.sql"


def receipt_statement(tenant,intent):
    if type(tenant) is not str or tenant not in TENANTS or type(intent) is not str or not INTENT.fullmatch(intent):
        raise Unavailable()
    return (f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL qualityrpa.tenant='{tenant}'; "
            "SET LOCAL statement_timeout='5s'; SET LOCAL DateStyle='ISO, YMD'; "
            "SELECT session_user||':'||current_setting('transaction_read_only')||':'||"
            "current_setting('row_security')||':'||coalesce(qrp_private.authorized_receipt_tenant(),'denied'); "
            f"SELECT * FROM qrp_doc33.read_signed_receipt('{intent}'); COMMIT;")


def parse_receipt(rows,tenant,intent):
    if type(tenant) is not str or tenant not in TENANTS or type(intent) is not str or not INTENT.fullmatch(intent):
        raise Unavailable()
    role=READERS[TENANTS.index(tenant)]
    if type(rows) is not list or len(rows) not in (1,2) or rows[0]!=role+":on:on:"+tenant:
        raise Unavailable()
    if len(rows)==1:
        return None
    if type(rows[1]) is not str or len(rows[1])>600:
        raise Unavailable()
    f=rows[1].split("|")
    if len(f)!=17 or any(not NUMBER.fullmatch(f[i]) for i in (3,10,12,15)):
        raise Unavailable()
    if f[0]!=tenant or f[4]!=intent:
        raise Unavailable()
    try:
        day=date.fromisoformat(f[14])
        if day.isoformat()!=f[14]:
            raise ValueError()
        review=Review(f[0],f[1],f[2],int(f[3]),f[4],f[5],f[6],f[7],f[8],"accepted")
        r=FamilyReceipt(review,f[9],int(f[10]),f[11],int(f[12]),f[13] or None,day,int(f[15]),f[16])
        receipt_digest(r,review)
    except (ValueError,Forbidden):
        raise Unavailable() from None
    return r


class SocketFamilyReader:
    def __init__(self,client):
        self._client=client
        self.calls=0

    def read_receipt(self,tenant,intent):
        sql=receipt_statement(tenant,intent)
        self.calls+=1
        role=READERS[TENANTS.index(tenant)]
        return parse_receipt(self._client.sql(role,sql),tenant,intent)


class LostResponseWriter:
    """Fault injection at the transport boundary, not a real network outage."""
    def __init__(self,client):
        self.client=client
        self.calls=0

    def dispatch(self,proof,mode=None):
        if mode=="before":
            raise RuntimeError("synthetic lost before dispatch")
        self.calls+=1
        tenant=proof.review.tenant
        result=self.client.sql(RUNTIME[TENANTS.index(tenant)],tx(tenant,statement(proof)))
        if mode=="after":
            if result!=["committed"]:
                raise AssertionError("expected committed fixture")
            raise RuntimeError("synthetic lost after commit")
        return result


def run(lab,root):
    a,b=TENANTS
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
    for tenant,k in keys.items():
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{tenant}',0,decode('{k.key.hex()}','hex'));",expected=["1"])
    read_keys={role:secrets.token_urlsafe(32) for role in READERS}
    for tenant,role in zip(TENANTS,READERS):
        pw=read_keys[role]
        if not TOKEN.fullmatch(pw):
            raise RuntimeError("Invalid fixture credential")
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{pw}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    read_client=ScopedSocket(lab.bins,lab.socket,"read",read_keys)
    write_client=ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
    reader=SocketFamilyReader(read_client)
    writer=LostResponseWriter(write_client)
    signer=DocumentSigner(keys)

    def fixture(tenant,family,n,rev):
        lab.sql(BOOTSTRAP,tx(tenant,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',family)}',{rev},"
                f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
                "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])

    fixture(a,1,1,1)
    fixture(a,2,2,1)
    fixture(b,1,1,1)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_document_reconciliation(path,mfa,ring,key_id(vault),audit)
    now=int(time.time())-8*STEP
    def reopen(checkpoint):
        return DocumentReconciliationStore(path,mfa,ring,audit,checkpoint,signer=signer,
                receipt_reader=reader,clock=lambda:now)
    store=reopen(anchor)
    for t in TENANTS:
        store.register_tenant(t)

    def account(tenant,name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        e=store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(e.manual_seed)
        store.activate(tenant,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(tenant,name,password,totp_at(seed,now//STEP)),seed
    author,_=account(a,"DEMO-AUTHOR","analista")
    reviewer,seed=account(a,"DEMO-REVIEWER","gestor")
    outsider,_=account(b,"DEMO-REVIEWER","gestor")
    def intent(n):
        nonlocal now
        item=store.request_review(author,"doc-approve",ident("R",n),1)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,item,"accepted",True,totp_at(seed,now//STEP))
        return item
    after= intent(1)
    before= intent(2)
    now=int(time.time())
    after_proof=store.prepare_document(reviewer,after)
    before_proof=store.prepare_document(reviewer,before)
    def check(label,fn,error=None):
        try:
            result=fn()
            if error or result is False:
                raise AssertionError()
        except (Forbidden,Unavailable,RuntimeError) as exc:
            if error is None or not isinstance(exc,error):
                raise RuntimeError("C2_"+label+" failed") from None
        except AssertionError:
            raise RuntimeError("C2_"+label+" failed") from None
        lab.passed+=1
        print("C2_"+label+"=PASS",flush=True)
    def observe(item):
        return store.reconcile_document(reviewer,item)["reconciliacao_sintetica"]
    check("LOST_BEFORE_DISPATCH",lambda:writer.dispatch(before_proof,"before"),RuntimeError)
    check("BEFORE_NOT_OBSERVED",lambda:observe(before)=="not_observed")
    check("NO_DISPATCH_ON_ABSENCE",lambda:writer.calls==0)
    check("LOST_AFTER_COMMIT",lambda:writer.dispatch(after_proof,"after"),RuntimeError)
    check("AFTER_CONFIRMED",lambda:observe(after)=="confirmed")
    check("REPEATED_CONFIRMATION",lambda:observe(after)=="confirmed")
    check("NO_REDISPATCH",lambda:writer.calls==1)
    store=reopen(store.checkpoint)
    check("REOPEN_CONFIRMED",lambda:observe(after)=="confirmed")
    check("UNAUTHORIZED_AUTHOR",lambda:store.reconcile_document(author,after),Forbidden)
    count=reader.calls
    check("CROSS_TENANT_TOKEN",lambda:store.reconcile_document(outsider,after),Forbidden)
    check("CROSS_TENANT_NO_QUERY",lambda:reader.calls==count)
    check("B_ABSENT_BEFORE_OWN_COMMIT",lambda:reader.read_receipt(b,after) is None)
    # Same intent ID in a different tenant; explicit synthetic fixture proof.
    rb=Review(b,ident("R",1),"doc-approve",1,after,secrets.token_hex(16),secrets.token_hex(32),
              "DEMO-AUTHOR","DEMO-REVIEWER","accepted")
    check("B_OWN_COMMIT",lambda:writer.dispatch(signer.issue(rb,int(time.time()),int(time.time())+20))==["committed"])
    check("B_EXACT_OWN_RECEIPT",lambda:reader.read_receipt(b,after).review==rb)
    check("A_EXACT_OWN_RECEIPT",lambda:reader.read_receipt(a,after).review==after_proof.review)
    fixture(a,1,3,2)
    r3=Review(a,ident("R",3),"doc-approve",1,secrets.token_hex(16),secrets.token_hex(16),
              secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER","accepted")
    check("NEW_REVISION_COMMIT",lambda:writer.dispatch(signer.issue(r3,int(time.time()),int(time.time())+20))==["committed"])
    check("HISTORICAL_RECEIPT_SURVIVES_REPLACEMENT",lambda:observe(after)=="confirmed")
    lab.check("C2_REPLACEMENT_STATE",BOOTSTRAP,f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',1)}'",expected=["substituida"])
    lab.sql(BOOTSTRAP,"SELECT qrp_doc33.revoke_key('DEMO-A',1);",expected=["t"])
    check("REVOKED_KEY_RECEIPT_SURVIVES",lambda:observe(after)=="confirmed")
    now+=TTL
    check("EXPIRED_PREPARATION_DENIED",lambda:store.prepare_document(reviewer,after),Forbidden)
    check("EXPIRED_HISTORICAL_READ",lambda:observe(after)=="confirmed")
    check("ABSENT_STILL_NOT_OBSERVED",lambda:observe(before)=="not_observed")
    # Dedicated reader principals have no raw table access or write capability.
    read_client.sql(READERS[0],tx(a,"SELECT * FROM qrp_doc33.signed_receipts"),error="42501")
    lab.passed+=1
    print("C2_DIRECT_RECEIPT_DENIED=PASS",flush=True)
    read_client.sql(READERS[0],tx(a,statement(after_proof)),error="42501")
    lab.passed+=1
    print("C2_READER_WRITE_DENIED=PASS",flush=True)
    lab.check("C2_WRITER_READ_DENIED",RUNTIME[0],tx(a,f"SELECT * FROM qrp_doc33.read_signed_receipt('{after}')"),error="42501")
    check("FORGED_READER_CONTEXT",lambda:parse_receipt(read_client.sql(READERS[1],receipt_statement(a,after)),a,after),Unavailable)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("SUSPENSION_NOT_ABSENCE",lambda:observe(after),Unavailable)
    check("B_UNAFFECTED",lambda:reader.read_receipt(b,after).review==rb)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=true WHERE tenant_id='DEMO-A';")
    check("RESUMED_DATABASE_READ",lambda:observe(after)=="confirmed")
    # Deliberate privileged corruption only, to test detection by signed audit.
    saved=reader.read_receipt(a,after).payload_digest
    lab.sql(BOOTSTRAP,f"UPDATE qrp_doc33.signed_receipts SET payload_digest=decode('{'0'*64}','hex') WHERE tenant_id='DEMO-A' AND intent_id='{after}';")
    check("CONFIRMED_RECEIPT_CHANGE_DENIED",lambda:observe(after),Unavailable)
    lab.sql(BOOTSTRAP,f"UPDATE qrp_doc33.signed_receipts SET payload_digest=decode('{saved}','hex') WHERE tenant_id='DEMO-A' AND intent_id='{after}';")
    check("RESTORED_RECEIPT_CONFIRMED",lambda:observe(after)=="confirmed")
    lab.check("C2_EXACT_SIGNED_RECEIPTS",BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;",expected=["3"])
    lab.sql(BOOTSTRAP,f"DELETE FROM qrp_doc33.signed_receipts WHERE tenant_id='DEMO-A' AND intent_id='{after}';")
    check("CONFIRMED_RECEIPT_LOSS_DENIED",lambda:observe(after),Unavailable)
    check("NO_RECONCILIATION_WRITES",lambda:writer.calls==3)
    check("AUDIT_INTEGRITY",lambda:store.verify_integrity()==store.checkpoint)
    print("IND33C2_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp33c2-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
                if flag=="ind33c2":
                    lab.check("C2_MIGRATION_GUARD",BOOTSTRAP,path.read_text(),error="P0001")
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND33C2_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND33C2 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND33C2 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
