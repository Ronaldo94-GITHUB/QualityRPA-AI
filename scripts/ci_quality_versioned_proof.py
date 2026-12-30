"""D3 key lifecycle lab, local socket only; no deployment."""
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

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_execution import Approval
from app.quality_approval_proof import Signer, SignedApprovalWriter
from app.quality_versioned_proof import KeyVersion, VersionedSigner, VersionedProof, versioned_payload
from app.quality_reconciliation import ReconciliationStore, initialize_reconciliation
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,Lab,pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3,SocketApprovalWriter
from scripts.ci_quality_approval_proof import D1,SocketProofTransport
from scripts.ci_quality_reconciliation import SocketReceiptReader
from scripts.ci_quality_target import SocketTargetReader

D3=Path(__file__).resolve().parents[1]/"db/ind32d3/001_versioned_keys.sql"


class SocketVersionedTransport:
    def __init__(self,lab):
        self.lab=lab

    @staticmethod
    def statement(p):
        if type(p) is not VersionedProof or type(p.mac) is not str or not re.fullmatch(r"[a-f0-9]{64}",p.mac):
            raise Unavailable()
        a=p.approval
        versioned_payload(a,p.version,p.expires)
        args=",".join("'"+x+"'" for x in (a.record,a.intent,a.instance,a.tag,a.author,a.reviewer))
        return "SELECT qrp_transition.approve_versioned_document("+args+",1,"+str(p.expires)+","+str(p.version)+",'"+p.mac+"');"

    def submit(self,p):
        sql=self.statement(p)
        tenant=p.approval.tenant
        role={"DEMO-A":RUNTIME[0],"DEMO-B":RUNTIME[1]}[tenant]
        rows=self.lab.sql(role,f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; SET LOCAL statement_timeout='5s'; "+sql+" COMMIT;")
        if rows not in (["committed"],["replay"],["denied"]):
            raise Unavailable()
        return rows[0]


def run(lab,root):
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}

    def rotate(tenant,expected,key):
        if tenant not in keys or type(expected) is not int or not 0<=expected<999999999 or type(key) is not bytes or len(key)!=32:
            raise Unavailable()
        return lab.sql(BOOTSTRAP,f"SELECT coalesce(qrp_private.rotate_approval_key('{tenant}',{expected},decode('{key.hex()}','hex'))::text,'denied');")[0]

    def revoke(tenant,version):
        if tenant not in keys or type(version) is not int or not 1<=version<=999999999:
            raise Unavailable()
        return lab.sql(BOOTSTRAP,f"SELECT qrp_private.revoke_approval_key('{tenant}',{version});")[0]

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

    for tenant in keys:
        check("D3_PROVISION_"+tenant[-1],lambda:rotate(tenant,0,keys[tenant].key)=="1")
    old=VersionedSigner(keys)
    transport=SocketVersionedTransport(lab)
    mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
    ring=KeyRing([vault])
    path=Path(root)/"identity.sqlite"
    anchor=initialize_reconciliation(path,mfa,ring,key_id(vault),audit)
    now=1800000000
    def open_store(checkpoint,signer):
        return ReconciliationStore(path,mfa,ring,audit,checkpoint,reader=SocketTargetReader(lab),
            writer=SignedApprovalWriter(signer,transport),receipt_reader=SocketReceiptReader(lab),clock=lambda:now)

    store=open_store(anchor,old)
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

    def reviewed(tenant,record):
        nonlocal now
        (author,_),(reviewer,seed)=accounts[tenant]
        intent=store.request_review(author,"doc-approve",record,1)["intencao_demo"]
        now+=STEP
        store.decide_review(reviewer,intent,"accepted",True,totp_at(seed,now//STEP))
        return intent,reviewer

    aid,ar=reviewed("DEMO-A",docs[0])
    bid,br=reviewed("DEMO-B",docs[0])
    check("D3_MFA_A_V1",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="committed")
    check("D3_MFA_B_V1",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    target,ar=reviewed("DEMO-A",docs[1])
    # SQL-only proof fixture, not a human approval.
    raw=Approval("DEMO-A",docs[2],secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
    stale=old.issue(raw)
    newkey=secrets.token_bytes(32)
    check("D3_ROTATE_A_V2",lambda:rotate("DEMO-A",1,newkey)=="2")
    check("D3_OLD_PROOF_DENIED",lambda:transport.submit(stale)=="denied")
    check("D3_STALE_SIGNER_DENIED",lambda:store.execute_document(ar,target),Forbidden)
    check("D3_STALE_ROTATION_DENIED",lambda:rotate("DEMO-A",1,secrets.token_bytes(32))=="denied")
    check("D3_HISTORICAL_KEY_REUSE_DENIED",lambda:rotate("DEMO-A",2,keys["DEMO-A"].key)=="denied")
    check("D3_OTHER_TENANT_KEY_REUSE_DENIED",lambda:rotate("DEMO-A",2,keys["DEMO-B"].key)=="denied")
    active={**keys,"DEMO-A":KeyVersion(2,newkey)}
    signer=VersionedSigner(active)
    store=open_store(store.checkpoint,signer)
    check("D3_MFA_A_V2",lambda:store.execute_document(ar,target)["resultado_sintetico"]=="committed")
    check("D3_V1_RECEIPT_REPLAY_V2",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    check("D3_B_V1_PRESERVED",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="replay")
    proof=signer.issue(raw)
    check("D3_TAMPER_KEY_VERSION_DENIED",lambda:transport.submit(replace(proof,version=1))=="denied")
    check("D3_VALID_V2_FIXTURE",lambda:transport.submit(proof)=="committed")
    check("D3_REVOKE_STALE_DENIED",lambda:revoke("DEMO-A",1)=="f")
    check("D3_REVOKE_ACTIVE",lambda:revoke("DEMO-A",2)=="t")
    check("D3_REVOKED_PROOF_DENIED",lambda:transport.submit(proof)=="denied")
    check("D3_REVOKED_FRESH_MAC_DENIED",lambda:transport.submit(signer.issue(raw))=="denied")
    check("D3_READ_RECEIPT_AFTER_REVOKE",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("D3_REVOKE_REPEAT_DENIED",lambda:revoke("DEMO-A",2)=="f")
    # Two simultaneous rotations on the same expected generation: exactly one wins.
    candidates=[secrets.token_bytes(32),secrets.token_bytes(32)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(lambda k:rotate("DEMO-A",2,k),candidates))
    check("D3_CONCURRENT_ROTATION",lambda:sorted(results)==["3","denied"])
    active["DEMO-A"]=KeyVersion(3,candidates[results.index("3")])
    store=open_store(store.checkpoint,VersionedSigner(active))
    nextid,ar=reviewed("DEMO-A",docs[3])
    check("D3_MFA_A_V3",lambda:store.execute_document(ar,nextid)["resultado_sintetico"]=="committed")
    check("D3_REVOKED_V2_AFTER_RECOVERY_DENIED",lambda:transport.submit(signer.issue(raw))=="denied")
    tx="BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "
    lab.check("D3_NO_DOWNGRADE_D1",RUNTIME[0],tx+SocketProofTransport.statement(Signer({t:v.key for t,v in keys.items()}).issue(raw))+" COMMIT;",error="42501")
    lab.check("D3_NO_DOWNGRADE_UNSIGNED",RUNTIME[0],tx+SocketApprovalWriter.statement(raw)+" COMMIT;",error="42501")
    lab.check("D3_KEY_READ_DENIED",RUNTIME[0],tx+"SELECT secret_key FROM qrp_private.approval_key_versions; COMMIT;",error="42501")
    lab.check("D3_KEY_WRITE_DENIED",RUNTIME[0],tx+"UPDATE qrp_private.approval_key_versions SET secret_key=NULL; COMMIT;",error="42501")
    lab.check("D3_RUNTIME_ROTATE_DENIED",RUNTIME[0],tx+"SELECT qrp_private.rotate_approval_key('DEMO-A',3,NULL); COMMIT;",error="42501")
    lab.check("D3_RUNTIME_REVOKE_DENIED",RUNTIME[0],tx+"SELECT qrp_private.revoke_approval_key('DEMO-A',3); COMMIT;",error="42501")
    lab.check("D3_HISTORICAL_SECRET_NULL",BOOTSTRAP,"SELECT count(*) FROM qrp_private.approval_key_versions WHERE key_state<>'active' AND secret_key IS NULL AND ended_at IS NOT NULL;",expected=["2"])
    lab.check("D3_ONE_ACTIVE_PER_TENANT",BOOTSTRAP,"SELECT count(*) FROM qrp_private.approval_key_versions WHERE key_state='active';",expected=["2"])
    lab.check("D3_A_EXACT_RECEIPTS",RUNTIME[0],tx+"SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["4"])
    lab.check("D3_B_EXACT_RECEIPTS",RUNTIME[1],"BEGIN; SET LOCAL qualityrpa.tenant='DEMO-B'; SELECT count(*) FROM qrp_transition.approvals; COMMIT;",expected=["1"])
    check("D3_CHAIN_VALID",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32D3_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32d3-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (("ind32b",MIGRATION),("ind32c3",C3),("ind32d1",D1),("ind32d3",D3)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32D3_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32D3 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
