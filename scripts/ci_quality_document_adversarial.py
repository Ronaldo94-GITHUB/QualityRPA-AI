"""IND33-D2: synthetic adversarial checks on disposable PostgreSQL only."""
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
import os
from pathlib import Path
import secrets
import select
import subprocess
import sys
import tempfile
import time

from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner
from app.quality_versioned_proof import KeyVersion
from scripts.ci_postgres_rls import BOOTSTRAP,DATABASE,RUNTIME,TOKEN,Lab,pg_binaries,process_env
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import READERS,ScopedSocket
from scripts.ci_quality_signed_families import B2,statement
from scripts.ci_quality_family_receipts import C2,SocketFamilyReader

APPLY="qrp_doc33.apply_signed_candidate(text,text,text,integer,text,text,text,text,text,integer,bigint,bigint,text)"
READ="qrp_doc33.read_signed_receipt(text)"
TABLES=("families","revisions","receipts","signed_receipts","signing_keys")


def run(lab):
    a,b=TENANTS
    keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
    read_keys={r:secrets.token_urlsafe(32) for r in READERS}
    for tenant,role in zip(TENANTS,READERS):
        key=keys[tenant]
        pw=read_keys[role]
        if not TOKEN.fullmatch(pw):
            raise RuntimeError("Invalid fixture credential")
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{tenant}',0,decode('{key.key.hex()}','hex'));",expected=["1"])
        lab.sql(BOOTSTRAP,f"ALTER ROLE {role} LOGIN PASSWORD '{pw}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    writer=ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
    reader=SocketFamilyReader(ScopedSocket(lab.bins,lab.socket,"read",read_keys))
    signer=DocumentSigner(keys)

    def scalar(label,sql,expected):
        lab.check("D2_"+label,BOOTSTRAP,sql,expected=[expected])

    def check(label,condition):
        if not condition:
            raise RuntimeError("D2_"+label+" failed")
        lab.passed+=1
        print("D2_"+label+"=PASS",flush=True)

    def fixture(tenant,family,n,rev=1):
        lab.sql(BOOTSTRAP,tx(tenant,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',family)}',{rev},"
            f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
            "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])

    def binding(tenant,n,intent=None,command="doc-approve",version=1):
        return Review(tenant,ident("R",n),command,version,intent or secrets.token_hex(16),
            secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER","accepted")

    def issue(r,lifetime=20):
        now=int(time.time())
        return signer.issue(r,now,now+lifetime)

    def send(p):
        t=p.review.tenant
        return writer.sql(RUNTIME[TENANTS.index(t)],tx(t,statement(p)))

    # Catalog permissions: check each privilege individually, not just a
    # combined any-of ACL expression. No direct writes/reads of core tables.
    for role in (*RUNTIME,*READERS):
        for table in TABLES:
            scalar(f"ACL_{role}_{table}",f"SELECT NOT EXISTS(SELECT 1 FROM unnest(ARRAY['SELECT','INSERT','UPDATE','DELETE','TRUNCATE','REFERENCES','TRIGGER']) p(priv) WHERE has_table_privilege('{role}','qrp_doc33.{table}',p.priv));","t")
    scalar("RLS_FORCED","SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='qrp_doc33' AND c.relname IN ('families','revisions','receipts','signed_receipts') AND c.relrowsecurity AND c.relforcerowsecurity;","4")
    for role in (*RUNTIME,*READERS):
        scalar(f"ROLE_FLAGS_{role}",f"SELECT NOT(rolsuper OR rolbypassrls OR rolcreaterole OR rolcreatedb OR rolreplication) FROM pg_roles WHERE rolname='{role}';","t")
        scalar(f"EXECUTE_{role}",f"SELECT has_function_privilege('{role}','{APPLY}','EXECUTE');","t" if role in RUNTIME[:2] else "f")
        scalar(f"READ_{role}",f"SELECT has_function_privilege('{role}','{READ}','EXECUTE');","t" if role in READERS else "f")

    # Fixture-only approval cannot be misrepresented as a signed receipt.
    fixture(a,1,1)
    unsigned=binding(a,1)
    lab.sql(BOOTSTRAP,tx(a,f"SELECT qrp_doc33.decide_fixture_revision('{ident('D',1)}',1,'{ident('R',1)}',"
        f"'{unsigned.intent}','doc-approve',1,'DEMO-AUTHOR','DEMO-REVIEWER',(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["committed"])
    check("UNSIGNED_RECEIPT_NOT_VISIBLE",reader.read_receipt(a,unsigned.intent) is None)
    check("UNSIGNED_TO_SIGNED_REPLAY_DENIED",send(issue(unsigned))==["denied"])

    # Same tenant, same intent, different families: exactly one transaction
    # wins, and losing family remains untouched.
    fixture(a,2,2)
    fixture(a,3,3)
    collision=secrets.token_hex(16)
    candidates=[issue(binding(a,n,collision)) for n in (2,3)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes=list(pool.map(send,candidates))
    check("CROSS_FAMILY_INTENT_EXACTLY_ONE",sorted(outcomes)==[["committed"],["denied"]])
    winner=candidates[outcomes.index(["committed"])]
    loser=candidates[outcomes.index(["denied"])]
    scalar("LOSER_DRAFT",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{loser.review.record}';","rascunho")
    check("WINNER_RECEIPT_MATCH",reader.read_receipt(a,collision).review==winner.review)
    check("LOSER_RETRY_DENIED",send(issue(loser.review))==["denied"])
    check("WINNER_REPLAY",send(issue(winner.review))==["replay"])

    # Same intent across tenants remains independent.
    fixture(b,2,2)
    other=binding(b,2,collision)
    check("OTHER_TENANT_SAME_INTENT",send(issue(other))==["committed"])
    check("OTHER_TENANT_RECEIPT_MATCH",reader.read_receipt(b,collision).review==other)

    # Rotate using CAS and ensure exact historical replay with a freshly
    # signed proof does not rewrite the original receipt's key or digest.
    prior=reader.read_receipt(a,collision)
    next_key=KeyVersion(2,secrets.token_bytes(32))
    scalar("STALE_ROTATION_CAS",f"SELECT qrp_doc33.rotate_key('DEMO-A',0,decode('{next_key.key.hex()}','hex')) IS NULL;","t")
    scalar("CROSS_TENANT_KEY_REUSE",f"SELECT qrp_doc33.rotate_key('DEMO-A',1,decode('{keys[b].key.hex()}','hex')) IS NULL;","t")
    scalar("ROTATE",f"SELECT qrp_doc33.rotate_key('DEMO-A',1,decode('{next_key.key.hex()}','hex'));","2")
    check("OLD_PROOF_REPLAY_DENIED",send(issue(winner.review))==["denied"])
    signer=DocumentSigner({**keys,a:next_key})
    check("FRESH_KEY_EXACT_REPLAY",send(issue(winner.review))==["replay"])
    check("ORIGINAL_RECEIPT_UNCHANGED",reader.read_receipt(a,collision)==prior)
    scalar("REUSE_RETIRED_KEY_DENIED",f"SELECT qrp_doc33.rotate_key('DEMO-A',2,decode('{keys[a].key.hex()}','hex')) IS NULL;","t")
    scalar("RETIRED_SECRET_CLEARED","SELECT secret_key IS NULL FROM qrp_doc33.signing_keys WHERE tenant_id='DEMO-A' AND key_version=1;","t")

    # Fail the final signed receipt insert AFTER the state and base receipt
    # changes. The enclosing statement must roll all of them back.
    fixture(a,4,4)
    old=binding(a,4)
    check("ATOMIC_FIXTURE_INITIAL_APPROVAL",send(issue(old))==["committed"])
    fixture(a,4,5,2)
    target=binding(a,5)
    lab.sql(BOOTSTRAP,"CREATE FUNCTION qrp_doc33.fixture_fail_receipt() RETURNS trigger LANGUAGE plpgsql AS $$ BEGIN RAISE EXCEPTION 'synthetic final receipt failure'; END $$; "
            "REVOKE ALL ON FUNCTION qrp_doc33.fixture_fail_receipt() FROM PUBLIC; "
            "CREATE TRIGGER fixture_fail_receipt BEFORE INSERT ON qrp_doc33.signed_receipts FOR EACH ROW EXECUTE FUNCTION qrp_doc33.fixture_fail_receipt();")
    try:
        lab.check("D2_FINAL_RECEIPT_FAILURE",RUNTIME[0],tx(a,statement(issue(target))),error="P0001")
    finally:
        lab.sql(BOOTSTRAP,"DROP TRIGGER fixture_fail_receipt ON qrp_doc33.signed_receipts; DROP FUNCTION qrp_doc33.fixture_fail_receipt();")
    scalar("ATOMIC_OLD_STILL_CURRENT",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',4)}';","vigente")
    scalar("ATOMIC_NEW_STILL_DRAFT",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',5)}';","rascunho")
    scalar("ATOMIC_BASE_RECEIPT_ABSENT",f"SELECT count(*) FROM qrp_doc33.receipts WHERE tenant_id='DEMO-A' AND intent_id='{target.intent}';","0")
    check("ATOMIC_SIGNED_RECEIPT_ABSENT",reader.read_receipt(a,target.intent) is None)
    check("RECOVERY_FRESH_PROOF",send(issue(target))==["committed"])
    scalar("RECOVERY_SUPERSESSION",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',4)}';","substituida")

    # A candidate must expire while waiting for the actual tenant row lock.
    # The lock holder is bootstrapped only in this disposable cluster.
    fixture(a,6,6)
    waiting=binding(a,6)
    env=process_env()
    env["PGPASSWORD"]=lab.credentials[BOOTSTRAP]
    holder=subprocess.Popen([str(lab.bins/"psql"),"-X","-qAt","--no-password","--set=ON_ERROR_STOP=1",
        "-h",str(lab.socket),"-U",BOOTSTRAP,"-d",DATABASE],stdin=subprocess.PIPE,stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,env=env,close_fds=True,text=True,bufsize=1)
    try:
        holder.stdin.write("BEGIN; SELECT tenant_id FROM qrp_private.tenant_registry WHERE tenant_id='DEMO-A' FOR UPDATE;\n")
        holder.stdin.flush()
        ready,_,_=select.select([holder.stdout],[],[],5)
        if not ready or holder.stdout.readline().strip()!="DEMO-A":
            raise RuntimeError("D2 lock holder not ready")
        p=issue(waiting,5)
        with ThreadPoolExecutor(max_workers=1) as pool:
            future=pool.submit(send,p)
            try:
                blocked=False
                until=time.monotonic()+3
                while time.monotonic()<until:
                    rows=lab.sql(BOOTSTRAP,"SELECT count(*) FROM pg_stat_activity WHERE usename='qrp_demo_a' AND wait_event_type='Lock';")
                    if rows and int(rows[0])>0:
                        blocked=True
                        break
                    time.sleep(.05)
                check("LOCK_WAIT_OBSERVED",blocked)
                time.sleep(max(0,p.expires-time.time()+.15))
            finally:
                holder.stdin.write("ROLLBACK;\n")
                holder.stdin.flush()
            check("EXPIRED_WHILE_LOCKED_DENIED",future.result(timeout=15)==["denied"])
    finally:
        if holder.poll() is None:
            holder.stdin.close()
            try:
                holder.wait(timeout=5)
            except subprocess.TimeoutExpired:
                holder.kill()
                holder.wait()
        if holder.stdout:
            holder.stdout.close()
    scalar("LOCKED_TARGET_STILL_DRAFT",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',6)}';","rascunho")
    check("LOCKED_NO_RECEIPT",reader.read_receipt(a,waiting.intent) is None)

    # SQL-side validation cannot be bypassed by skipping the Python adapter.
    p=issue(waiting)
    good=statement(p)
    for label,bad in (
        ("NULL_INTENT",good.replace("'"+waiting.intent+"'","NULL")),
        ("BAD_COMMAND",good.replace("'doc-approve'","'unmapped-command'")),
        ("BAD_MAC",good.replace("'"+p.mac+"'","'invalid'")),
        ("WRONG_TENANT",good.replace("'DEMO-A'","'DEMO-B'",1)),
        ("NULL_TIME",good.replace(f",{p.expires},",",NULL,",1)),
    ):
        lab.check("D2_SQL_"+label,RUNTIME[0],tx(a,bad),expected=["denied"])
    lab.check("D2_READ_ONLY_CANNOT_WRITE",RUNTIME[0],
        "BEGIN READ ONLY; SET LOCAL qualityrpa.tenant='DEMO-A'; "+good+"; COMMIT;",error="25006")
    scalar("FINAL_DRAFT_PRESERVED",f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',6)}';","rascunho")
    scalar("FINAL_EXACT_SIGNED_RECEIPTS","SELECT count(*) FROM qrp_doc33.signed_receipts;","4")
    scalar("FINAL_EXACT_BASE_RECEIPTS","SELECT count(*) FROM qrp_doc33.receipts;","5")
    print("IND33D2_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp33d2-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
            run(lab)
        finally:
            lab.stop()
    print("IND33D2_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND33D2 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND33D2 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
