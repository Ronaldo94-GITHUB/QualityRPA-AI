"""Synthetic signed family transactions on a fresh private PostgreSQL cluster."""
import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import os
import secrets
import sys
import tempfile
import time

from app.identity import Forbidden
from app.identity_mfa import STEP,totp_at
from app.quality_document_lifecycle import HEX,Review
from app.quality_document_proof import DocumentProof,DocumentProofStore,DocumentSigner,initialize_document_proof,payload
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,Lab,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import READERS,ScopedSocket

B2=Path(__file__).resolve().parents[1]/"db/ind33b2b/001_signed_family_decisions.sql"


def arguments(proof):
    """Only the closed synthetic candidate grammar is serialized as SQL."""
    if type(proof) is not DocumentProof or type(proof.mac) is not str or not HEX.fullmatch(proof.mac):
        raise Forbidden()
    r=proof.review
    payload(r,proof.key_version,proof.issued,proof.expires)
    return (f"'{r.tenant}','{r.record}','{r.operation}',{r.expected_version},'{r.intent}',"
            f"'{r.instance}','{r.acceptance_tag}','{r.requester}','{r.reviewer}',"
            f"{proof.key_version},{proof.issued},{proof.expires}")


def statement(proof):
    return f"SELECT qrp_doc33.apply_signed_candidate({arguments(proof)},'{proof.mac}')"


def run(lab,root):
    a,b=TENANTS
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
    for tenant,value in keys.items():
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{tenant}',0,decode('{value.key.hex()}','hex'));",expected=["1"])
    signer=DocumentSigner(keys)
    client=ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
    read_keys={r:secrets.token_urlsafe(32) for r in READERS}
    for tenant,role in zip(TENANTS,READERS):
        password=read_keys[role]
        if not TOKEN.fullmatch(password):
            raise RuntimeError("Invalid fixture credential")
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    reader=ScopedSocket(lab.bins,lab.socket,"read",read_keys)

    def fixture(tenant,family,n,revision):
        lab.sql(BOOTSTRAP,tx(tenant,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',family)}',{revision},"
            f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
            "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])

    def synth(tenant,n,code="doc-approve",version=1,*,author="DEMO-AUTHOR",issued=None):
        r=Review(tenant,ident("R",n),code,version,secrets.token_hex(16),secrets.token_hex(16),
                 secrets.token_hex(32),author,"DEMO-REVIEWER","accepted")
        start=int(time.time()) if issued is None else issued
        return signer.issue(r,start,start+20)

    def send(proof,tenant=None,role=None):
        tenant=proof.review.tenant if tenant is None else tenant
        role=RUNTIME[TENANTS.index(tenant)] if role is None else role
        return client.sql(role,tx(tenant,statement(proof)))

    def check(label,proof,result,**kwargs):
        if send(proof,**kwargs)!=[result]:
            raise RuntimeError("B2_"+label+" failed")
        lab.passed+=1
        print("B2_"+label+"=PASS",flush=True)

    def scalar(label,sql,expected):
        lab.check("B2_"+label,BOOTSTRAP,sql,expected=[expected])

    fixture(a,1,1,1)
    fixture(b,1,1,1)
    # One genuine human-review flow; use a past synthetic identity clock for
    # enrolment/MFA ticks, then align candidate issue with live lab DB clock.
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_document_proof(path,mfa,ring,key_id(vault),audit)
    now=int(time.time())-4*STEP
    store=DocumentProofStore(path,mfa,ring,audit,anchor,signer=signer,clock=lambda:now)
    store.register_tenant(a)
    def account(name,role):
        nonlocal now
        password=secrets.token_urlsafe(32)
        enrol=store.provision(a,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(enrol.manual_seed)
        store.activate(a,name,password,totp_at(seed,now//STEP))
        now+=STEP
        return store.login(a,name,password,totp_at(seed,now//STEP)),seed
    author,_=account("DEMO-AUTHOR","analista")
    reviewer,seed=account("DEMO-REVIEWER","gestor")
    def human(n,code,version):
        nonlocal now
        item=store.request_review(author,code,ident("R",n),version)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,item,"accepted",True,totp_at(seed,now//STEP))
        # Initial review is in the synthetic past; only first candidate uses
        # this human path, subsequent operation matrices use explicit fixtures.
        now=int(time.time())
        return store.prepare_document(reviewer,item)

    first=human(1,"doc-approve",1)
    scalar("CANONICAL_PARITY",f"SELECT qrp_doc33.canonical_candidate({arguments(first)})",
           payload(first.review,first.key_version,first.issued,first.expires).decode("ascii"))
    check("MFA_TO_POSTGRES",first,"committed")
    check("EXACT_REPLAY",first,"replay")
    check("CROSS_TENANT_CONTEXT",first,"denied",tenant=b)
    check("FORGED_CONTEXT",first,"denied",tenant=a,role=RUNTIME[1])
    check("B_INDEPENDENT",synth(b,1),"committed")
    fixture(a,1,2,2)
    p=synth(a,2)
    check("TAMPER_COMMAND",replace(p,review=replace(p.review,operation="doc-reject")),"denied")
    check("TAMPER_KEY_VERSION",replace(p,key_version=2),"denied")
    check("TAMPER_MAC",replace(p,mac=("1" if p.mac[0]=="0" else "0")+p.mac[1:]),"denied")
    check("WRONG_AUTHOR",synth(a,2,author="DEMO-OTHER"),"denied")
    check("UNKNOWN_RECORD",synth(a,99),"denied")
    check("EXPIRED",synth(a,2,issued=int(time.time())-25),"denied")
    check("FUTURE",synth(a,2,issued=int(time.time())+30),"denied")
    scalar("NO_SIDE_EFFECT_ON_DENIAL","SELECT count(*) FROM qrp_doc33.signed_receipts","2")
    # Rollback intentionally after an otherwise valid signed replacement.
    lab.check("B2_TRANSACTION_ROLLBACK",RUNTIME[0],tx(a,statement(p),rollback=True),expected=["committed"])
    scalar("OLD_CURRENT_PRESERVED","SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND revision=1","vigente")
    scalar("ROLLBACK_SIGNED_RECEIPT_ABSENT","SELECT count(*) FROM qrp_doc33.signed_receipts","2")
    check("SIGNED_REPLACEMENT",p,"committed")
    scalar("SUPERSEDED","SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND revision=1","substituida")
    scalar("REPLACED_RECORD_BOUND",f"SELECT replaced_record FROM qrp_doc33.receipts WHERE tenant_id='DEMO-A' AND record_id='{ident('R',2)}'",ident("R",1))
    changed=signer.issue(replace(p.review,acceptance_tag=secrets.token_hex(32)),int(time.time()),int(time.time())+20)
    check("SIGNED_INTENT_DIFFERENT_TAG",changed,"denied")
    fixture(a,1,3,3)
    check("SIGNED_REJECTION",synth(a,3,"doc-reject"),"committed")
    check("SIGNED_OBSOLESCENCE",synth(a,2,"doc-obsolete",2),"committed")
    fixture(a,1,4,4)
    candidates=[synth(a,4),synth(a,4,"doc-reject")]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(send,candidates))
    if sorted(results)!=[["committed"],["denied"]]:
        raise RuntimeError("B2 concurrent decision failure")
    lab.passed+=1
    print("B2_CONCURRENT_EXACTLY_ONE=PASS",flush=True)
    fixture(a,2,5,1)
    before=synth(a,5)
    newkey=KeyVersion(2,secrets.token_bytes(32))
    scalar("ROTATION",f"SELECT qrp_doc33.rotate_key('DEMO-A',1,decode('{newkey.key.hex()}','hex'))","2")
    check("RETIRED_KEY_DENIED",before,"denied")
    signer=DocumentSigner({**keys,a:newkey})
    check("ACTIVE_KEY_ACCEPTED",synth(a,5),"committed")
    fixture(a,3,6,1)
    pending=synth(a,6)
    scalar("REVOCATION","SELECT qrp_doc33.revoke_key('DEMO-A',2)","t")
    check("REVOKED_KEY_DENIED",pending,"denied")
    fixture(b,2,7,1)
    check("B_UNAFFECTED",synth(b,7),"committed")
    fixture(b,3,8,1)
    pending_b=synth(b,8)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-B';")
    check("SUSPENDED_TENANT",pending_b,"denied")
    lab.check("B2_DIRECT_KEYS_DENIED",RUNTIME[0],tx(a,"SELECT * FROM qrp_doc33.signing_keys"),error="42501")
    lab.check("B2_DIRECT_UPDATE_DENIED",RUNTIME[0],tx(a,"UPDATE qrp_doc33.revisions SET state='rascunho'"),error="42501")
    lab.check("B2_FIXTURE_BYPASS_DENIED",RUNTIME[0],tx(a,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',1)}',5,'{ident('R',9)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',9)}',CURRENT_DATE)"),error="42501")
    lab.check("B2_KEY_ADMIN_DENIED",RUNTIME[0],tx(a,"SELECT qrp_doc33.revoke_key('DEMO-A',2)"),error="42501")
    lab.check("B2_WRITER_RECEIPT_DENIED",RUNTIME[0],tx(a,"SELECT * FROM qrp_doc33.signed_receipts"),error="42501")
    reader.sql(READERS[0],tx(a,statement(first)),error="42501")
    lab.passed+=1
    print("B2_READER_CANNOT_EXECUTE=PASS",flush=True)
    scalar("EXACT_SIGNED_RECEIPTS","SELECT count(*) FROM qrp_doc33.signed_receipts","8")
    scalar("EXACT_BASE_RECEIPTS","SELECT count(*) FROM qrp_doc33.receipts","8")
    scalar("LEGACY_UNCHANGED","SELECT count(*) FROM qrp_transition.approvals","0")
    if store.verify_integrity()!=store.checkpoint:
        raise RuntimeError("B2 signed identity audit mismatch")
    lab.passed+=1
    print("B2_IDENTITY_AUDIT=PASS",flush=True)
    print("IND33B2B_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp33b2b-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2)):
                if flag=="ind33b2b":
                    lab.check("B2_MIGRATION_GUARD",BOOTSTRAP,path.read_text(),error="P0001")
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND33B2B_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND33B2B failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND33B2B failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
