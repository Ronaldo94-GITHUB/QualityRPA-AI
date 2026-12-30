"""D4 isolated SQL credential surfaces; no real database or deployment."""
import base64
from dataclasses import replace
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile
from types import MappingProxyType

from app.identity import Forbidden,Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_execution import Approval
from app.quality_review import INTENT
from app.quality_approval_proof import SignedApprovalWriter,canonical
from app.quality_versioned_proof import KeyVersion,VersionedSigner
from app.quality_reconciliation import Receipt,ReconciliationStore,initialize_reconciliation
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,DATABASE,Lab,pg_binaries,process_env
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3,SocketApprovalWriter
from scripts.ci_quality_approval_proof import D1
from scripts.ci_quality_versioned_proof import D3,SocketVersionedTransport

D4=Path(__file__).resolve().parents[1]/"db/ind32d4/001_service_roles.sql"
READERS=("qrp_receipt_a","qrp_receipt_b")
PURPOSES={"execute":frozenset(RUNTIME[:2]),"read":frozenset(READERS)}


class ScopedSocket:
    """One purpose/role set only; never retains a Lab or administrator login."""

    def __init__(self,bins,socket,purpose,credentials):
        if purpose not in PURPOSES or set(credentials)!=PURPOSES[purpose]:
            raise Unavailable()
        if any(type(v) is not str or not TOKEN.fullmatch(v) for v in credentials.values()):
            raise Unavailable()
        if len(set(credentials.values()))!=len(credentials):
            raise Unavailable()
        self._psql=Path(bins)/"psql"
        self._socket=Path(socket)
        self._purpose=purpose
        self._credentials=MappingProxyType(dict(credentials))

    def __repr__(self):
        return "<ScopedSocket redacted>"

    def sql(self,role,sql,*,expected=None,error=None):
        if type(role) is not str or role not in self._credentials:
            raise Unavailable()
        # Trusted hardcoded lab statements only; credential is scoped to this
        # subprocess. No inherited PG environment, bootstrap or opposite role.
        env=process_env()
        env["PGPASSWORD"]=self._credentials[role]
        result=subprocess.run([str(self._psql),"-X","-qAt","--no-password","--set=ON_ERROR_STOP=1",
            "--set=VERBOSITY=verbose","-h",str(self._socket),"-U",role,"-d",DATABASE],
            input=sql,text=True,capture_output=True,env=env,timeout=40,check=False)
        states=re.findall(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5}):",result.stderr)
        if error is not None:
            if result.returncode==0 or error not in states:
                raise RuntimeError("Expected SQLSTATE "+error+"; observed "+",".join(states))
            return
        if result.returncode:
            raise RuntimeError("Scoped database failure; SQLSTATE="+",".join(states))
        rows=result.stdout.strip().splitlines()
        if expected is not None and rows!=expected:
            raise RuntimeError("Scoped result mismatch; contents withheld")
        return rows


class ScopedReceiptReader:
    def __init__(self,client):
        self._client=client
        self.calls=0

    def read_receipt(self,tenant,intent):
        if type(tenant) is not str or tenant not in ("DEMO-A","DEMO-B") or type(intent) is not str or not INTENT.fullmatch(intent):
            raise Unavailable()
        role={"DEMO-A":READERS[0],"DEMO-B":READERS[1]}[tenant]
        self.calls+=1
        rows=self._client.sql(role,f"BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY; SET LOCAL qualityrpa.tenant='{tenant}'; "
            "SET LOCAL statement_timeout='5s'; SELECT session_user||':'||current_setting('transaction_read_only')||':'||current_setting('row_security')||':'||coalesce(qrp_private.authorized_receipt_tenant(),'denied'); "
            "SELECT tenant_id||':'||record_id||':'||intent_id||':'||identity_instance||':'||acceptance_tag||':'||author_id||':'||reviewer_id||':'||from_version||':'||to_version||':'||to_state "
            f"FROM qrp_transition.read_exact_receipt('{intent}'); COMMIT;")
        if not isinstance(rows,list) or not rows or rows[0]!=role+":on:on:"+tenant or len(rows)>2:
            raise Unavailable()
        if len(rows)==1:
            return None
        fields=rows[1].split(":")
        if len(fields)!=10 or fields[7:]!=["1","2","vigente"]:
            raise Unavailable()
        a=Approval(*fields[:7],1)
        canonical(a,1)
        if a.tenant!=tenant or a.intent!=intent:
            raise Unavailable()
        return Receipt(a,2,"vigente")


def run(lab,root):
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
    docs=["DEMO-R-"+f"{n:032x}" for n in range(1,3)]
    # Provision fixtures using old grants before D4 strips them.
    for tenant,role in zip(keys,RUNTIME):
        lab.sql(BOOTSTRAP,f"SELECT qrp_private.rotate_approval_key('{tenant}',0,decode('{keys[tenant].key.hex()}','hex'));",expected=["1"])
        for n,record in enumerate(docs):
            lab.sql(role,f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; INSERT INTO qrp_quality.records(tenant_id,kind,record_id,operation_id) VALUES ('{tenant}','document','{record}','DEMO-E-{n:032x}'); COMMIT;")
            lab.sql(BOOTSTRAP,f"INSERT INTO qrp_transition.document_authors(tenant_id,record_id,author_id) VALUES ('{tenant}','{record}','DEMO-AUTHOR');")
    lab.sql(BOOTSTRAP,"SET qualityrpa.ind32d4_disposable='yes';\n"+D4.read_text(encoding="utf-8"))
    read_keys={r:secrets.token_urlsafe(32) for r in READERS}
    for tenant,role in zip(keys,READERS):
        password=read_keys[role]
        if not TOKEN.fullmatch(password):
            raise Unavailable()
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    write_client=ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
    read_client=ScopedSocket(lab.bins,lab.socket,"read",read_keys)
    reader=ScopedReceiptReader(read_client)
    signer=VersionedSigner(keys)
    transport=SocketVersionedTransport(write_client)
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
        enroll=store.provision(tenant,name,role,password,("auditorias-qualidade",))
        seed=base64.b32decode(enroll.manual_seed)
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
    check("D4_A_MFA_WRITE",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="committed")
    check("D4_B_MFA_WRITE",lambda:store.execute_document(br,bid)["resultado_sintetico"]=="committed")
    check("D4_A_RECEIPT_READ",lambda:store.reconcile_document(ar,aid)["reconciliacao_sintetica"]=="confirmed")
    check("D4_B_RECEIPT_READ",lambda:store.reconcile_document(br,bid)["reconciliacao_sintetica"]=="confirmed")
    check("D4_A_REPLAY",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    check("D4_CROSS_INTENT_DENIED",lambda:store.reconcile_document(br,aid),Forbidden)

    raw=Approval("DEMO-A",docs[1],secrets.token_hex(16),secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
    stmt=transport.statement(signer.issue(raw))
    tx="BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "
    def restricted(label,client,role,body,*,expected=None,error=None):
        nonlocal count
        client.sql(role,tx+body+" COMMIT;",expected=expected,error=error)
        count+=1
        print(label+"=PASS",flush=True)

    restricted("D4_READER_CANNOT_EXECUTE",read_client,READERS[0],stmt,error="42501")
    restricted("D4_READER_CANNOT_READ_TABLE",read_client,READERS[0],"SELECT count(*) FROM qrp_transition.approvals;",error="42501")
    restricted("D4_READER_CANNOT_INSERT",read_client,READERS[0],"INSERT INTO qrp_transition.approvals DEFAULT VALUES;",error="42501")
    restricted("D4_READER_CANNOT_ROTATE",read_client,READERS[0],"SELECT qrp_private.rotate_approval_key('DEMO-A',1,NULL);",error="42501")
    restricted("D4_READER_CANNOT_READ_KEYS",read_client,READERS[0],"SELECT secret_key FROM qrp_private.approval_key_versions;",error="42501")
    restricted("D4_WRITER_CANNOT_READ_RECEIPT",write_client,RUNTIME[0],f"SELECT * FROM qrp_transition.read_exact_receipt('{aid}');",error="42501")
    restricted("D4_WRITER_CANNOT_READ_TABLE",write_client,RUNTIME[0],"SELECT count(*) FROM qrp_transition.approvals;",error="42501")
    restricted("D4_WRITER_CANNOT_DIRECT_INSERT",write_client,RUNTIME[0],"INSERT INTO qrp_transition.approvals DEFAULT VALUES;",error="42501")
    restricted("D4_WRITER_CANNOT_LEGACY_CRUD",write_client,RUNTIME[0],"SELECT count(*) FROM qrp_quality.records;",error="42501")
    restricted("D4_WRITER_NO_UNSIGNED",write_client,RUNTIME[0],SocketApprovalWriter.statement(raw),error="42501")
    restricted("D4_WRITER_CANNOT_SWITCH_ROLE",write_client,RUNTIME[0],"SET ROLE qrp_runtime;",error="42501")
    restricted("D4_READER_CANNOT_SWITCH_ROLE",read_client,READERS[0],"SET ROLE qrp_demo_a;",error="42501")
    restricted("D4_READER_CROSS_CONTEXT_EMPTY",read_client,READERS[1],f"SELECT count(*) FROM qrp_transition.read_exact_receipt('{aid}');",expected=["0"])
    restricted("D4_READER_OTHER_TENANT_EMPTY",read_client,READERS[0],f"SELECT count(*) FROM qrp_transition.read_exact_receipt('{bid}');",expected=["0"])
    restricted("D4_WRITER_FORGED_CONTEXT_DENIED",write_client,RUNTIME[1],stmt,expected=["denied"])
    check("D4_WRITER_CLIENT_NO_READER_LOGIN",lambda:write_client.sql(READERS[0],"SELECT 1;"),Unavailable)
    check("D4_READER_CLIENT_NO_BOOTSTRAP_LOGIN",lambda:read_client.sql(BOOTSTRAP,"SELECT 1;"),Unavailable)
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.receipt_reader_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("D4_READER_DISABLED_UNAVAILABLE",lambda:store.reconcile_document(ar,aid),Unavailable)
    check("D4_WRITER_INDEPENDENT_OF_READER",lambda:store.execute_document(ar,aid)["resultado_sintetico"]=="replay")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.receipt_reader_registry SET active=true WHERE tenant_id='DEMO-A';")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("D4_TENANT_SUSPENDED_READ",lambda:store.reconcile_document(ar,aid),Unavailable)
    check("D4_TENANT_SUSPENDED_WRITE",lambda:store.execute_document(ar,aid),Forbidden)
    check("D4_B_UNAFFECTED",lambda:store.reconcile_document(br,bid)["reconciliacao_sintetica"]=="confirmed")
    lab.check("D4_RECEIPTS_UNCHANGED",BOOTSTRAP,"SELECT count(*) FROM qrp_transition.approvals;",expected=["2"])
    lab.check("D4_ROLES_NO_LEGACY_MEMBERSHIP",BOOTSTRAP,"SELECT count(*) FROM pg_auth_members m JOIN pg_roles r ON r.oid=m.roleid JOIN pg_roles u ON u.oid=m.member WHERE r.rolname='qrp_runtime' AND u.rolname IN ('qrp_demo_a','qrp_demo_b','qrp_receipt_a','qrp_receipt_b','qrp_unmapped');",expected=["0"])
    check("D4_SIGNED_HISTORY",lambda:store.verify_integrity()==store.checkpoint)
    print("IND32D4_CASES="+str(count+lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32d4-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (("ind32b",MIGRATION),("ind32c3",C3),("ind32d1",D1),("ind32d3",D3)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab,tmp)
        finally:
            lab.stop()
    print("IND32D4_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired,Forbidden,Unavailable):
        print("IND32D4 lab failure; confidential details withheld",file=sys.stderr)
        sys.exit(1)
