"""IND34-C2-B2: real local PostgreSQL + SQLite MFA review, synthetic only."""
import base64
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
import os
import secrets
import sys
import tempfile
from threading import Barrier

from app.identity import Denied, Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_retention_review import RetentionReviewStore, initialize_retention_review
from app.secret_vault import KeyRing, key_id
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, TOKEN, pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS, create, decide, ident, tx
from scripts.ci_quality_signed_families import B2
from scripts.ci_quality_family_receipts import C2
from scripts.ci_quality_document_retention_inventory import C2A, read_sql
from scripts.retention_inventory_reader import ROLES, RetentionSocketReader

C2B2=Path(__file__).resolve().parents[1]/"db/ind34c2/002_versioned_retention_inventory.sql"
READ="SELECT qrp_doc33.read_versioned_retention_inventory()"


def run(lab,root):
    a,b="DEMO-A","DEMO-B"
    passwords={}
    def check(label,ok):
        if not ok:
            raise RuntimeError("IND34C2B2_"+label+" failed")
        lab.passed+=1
        print("IND34C2B2_"+label+"=PASS",flush=True)
    def deny(label,exc,action):
        try:
            action()
        except exc:
            check(label,True)
        else:
            check(label,False)
    def fixture(t,statement,expected):
        lab.sql(BOOTSTRAP,tx(t,statement),expected=[expected])
    def hold(expected,state,record=1):
        return f"SELECT qrp_doc33.append_fixture_hold('{ident('R',record)}',{expected},'{state}')"
    def policy(expected,days):
        return f"SELECT qrp_doc33.append_fixture_policy({expected},{days},60,90)"
    for t,role in ROLES.items():
        password=secrets.token_urlsafe(32)
        if not TOKEN.fullmatch(password):
            raise RuntimeError("Invalid generated credential")
        passwords[role]=password
        lab.credentials[role]=password
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; "
                f"INSERT INTO qrp_private.retention_reader_registry(tenant_id,db_login) VALUES ('{t}','{role}');")
        fixture(t,create(1,1),"created")
        fixture(t,decide(1,1,"doc-reject",1,2),"committed")
        fixture(t,policy(0,30),"appended")
    fixture(a,create(2,3),"created")
    fixture(a,hold(0,"clear"),"appended")
    fixture(b,hold(0,"clear"),"appended")
    reader=RetentionSocketReader(lab.bins,lab.socket,passwords)
    check("READ_TENANT_A",len(reader.read(a).revisions)==2)
    check("READ_TENANT_B",len(reader.read(b).revisions)==1)
    check("MISSING_HOLD_VERSION_ZERO",dict(reader.read(a).hold_versions)[ident("R",2)]==0)
    check("READER_CONTEXT_ISOLATION",read_sql(lab,ROLES[a],tx(b,READ))==[])
    check("READER_CONTEXT_REQUIRED",read_sql(lab,ROLES[a],READ+";")==[])
    lab.check("IND34C2B2_WRITER_NO_READER",RUNTIME[0],tx(a,READ),error="42501")
    read_sql(lab,ROLES[a],tx(a,hold(1,"active")),error="42501")
    check("READER_NO_HOLD_WRITE",True)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"retention-identity.sqlite"
    anchor=initialize_retention_review(path,mfa,ring,key_id(vault),audit)
    now=int(datetime(2027,4,1,tzinfo=timezone.utc).timestamp())
    store=RetentionReviewStore(path,mfa,ring,audit,anchor,reader=reader,clock=lambda:now)
    def account(t,name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        e=store.provision(t,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(e.manual_seed)
        store.activate(t,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(t,name,password,totp_at(seed,now//STEP)),seed
    store.register_tenant(a)
    author,_=account(a,"DEMO-AUTHOR","analista")
    reviewer,seed=account(a,"DEMO-REVIEWER","gestor")
    store.register_tenant(b)
    other_author,_=account(b,"DEMO-AUTHOR","analista")
    other_reviewer,_=account(b,"DEMO-REVIEWER","gestor")
    def approve(req):
        nonlocal now
        now+=STEP
        return store.decide_retention(reviewer,req["intent"],req["digest"],"accepted",True,totp_at(seed,now//STEP))
    req=store.request_retention(author)
    other=store.request_retention(other_author)
    check("CANDIDATE_EXACT",req["candidate_records"]==(ident("R",1),))
    check("TENANT_DIGEST_DISTINCT",req["digest"]!=other["digest"])
    deny("CROSS_TENANT_REVIEW",Forbidden,lambda:store.inspect_retention(other_reviewer,req["intent"]))
    deny("SELF_REVIEW",Forbidden,lambda:store.inspect_retention(author,req["intent"]))
    check("INSPECT_DIGEST",store.inspect_retention(reviewer,req["intent"])["digest"]==req["digest"])
    now+=STEP
    good=totp_at(seed,now//STEP)
    bad=str((int(good[0])+1)%10)+good[1:]
    deny("FRESH_MFA_REQUIRED",Denied,lambda:store.decide_retention(reviewer,req["intent"],req["digest"],"accepted",True,bad))
    accepted=store.decide_retention(reviewer,req["intent"],req["digest"],"accepted",True,good)
    check("AUTHENTICATED_ACCEPTANCE",accepted["state"]=="accepted" and not accepted["disposal_authorized"])
    check("OBSERVED_CURRENT",store.observe_retention(reviewer,req["intent"])==accepted)
    # One concurrent writer transaction performs a hold round trip. The
    # snapshot can see either committed state, never intermediate version 2.
    barrier=Barrier(2)
    def roundtrip():
        barrier.wait(timeout=10)
        lab.sql(BOOTSTRAP,tx(a,hold(1,"active")+"; "+hold(2,"clear")),expected=["appended","appended"])
    def concurrent_read():
        barrier.wait(timeout=10)
        return reader.read(a)
    with ThreadPoolExecutor(max_workers=2) as pool:
        w=pool.submit(roundtrip)
        r=pool.submit(concurrent_read)
        w.result(timeout=30)
        observed=r.result(timeout=30)
    check("ATOMIC_HOLD_SNAPSHOT",dict(observed.hold_versions)[ident("R",1)] in (1,3)
          and observed.revisions[0].hold=="clear")
    check("MONOTONIC_HOLD_VERSION",dict(reader.read(a).hold_versions)[ident("R",1)]==3)
    deny("ABA_APPROVAL_INVALIDATED",Forbidden,lambda:store.observe_retention(reviewer,req["intent"]))
    check("OTHER_TENANT_UNCHANGED",dict(reader.read(b).hold_versions)[ident("R",1)]==1)
    changed=store.request_retention(author)
    check("NEW_DIGEST",changed["digest"]!=req["digest"])
    store.inspect_retention(reviewer,changed["intent"])
    fixture(a,policy(1,31),"appended")
    deny("POLICY_CHANGE_BEFORE_DECISION",Forbidden,lambda:approve(changed))
    final=store.request_retention(author)
    store.inspect_retention(reviewer,final["intent"])
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.retention_reader_registry SET active=false WHERE tenant_id='DEMO-A';")
    deny("REVOKED_READER_FAIL_CLOSED",Unavailable,lambda:approve(final))
    check("OTHER_READER_STILL_AVAILABLE",reader.read(b).policy.tenant==b)
    check("AUDIT_CHAIN_VERIFIED",store.verify_integrity()==store.checkpoint)
    check("NO_DOCUMENT_DELETION",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.revisions;")==["3"])
    check("NO_RECEIPT_DELETION",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.receipts;")==["2"])
    check("VERSION_HISTORY_PRESERVED",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.retention_holds;")==["4"])
    print("IND34C2B2_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp34c2b2-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2),("ind34c2",C2A)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            lab.check("IND34C2B2_MIGRATION_GUARD",BOOTSTRAP,C2B2.read_text(),error="P0001")
            lab.sql(BOOTSTRAP,"SET qualityrpa.ind34c2b2_disposable='yes';\n"+C2B2.read_text())
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND34C2B2_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("IND34C2B2 failed: "+str(exc) if isinstance(exc,RuntimeError) else "IND34C2B2 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
