"""IND34-B1: cold backup/restore drill, synthetic local clusters only."""
import base64
from contextlib import closing
import hashlib
import os
from pathlib import Path
import secrets
import shutil
import sqlite3
import stat
import sys
import tempfile
import time

from app.identity import Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner
from app.quality_document_reconciliation import DocumentReconciliationStore,initialize_document_reconciliation
from app.quality_versioned_proof import KeyVersion
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,RUNTIME,TOKEN,Lab,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,TENANTS,ident,tx
from scripts.ci_quality_scoped_roles import READERS,ScopedSocket
from scripts.ci_quality_signed_families import B2,statement
from scripts.ci_quality_family_receipts import C2,SocketFamilyReader

MAX_BYTES=512*1024*1024
MAX_ENTRIES=10000


def tree_manifest(root):
    """Exact bounded local inventory, rejecting links and special files."""
    root=Path(root)
    if root.is_symlink() or not root.is_dir():
        raise RuntimeError("Invalid recovery tree")
    items={}
    total=0
    def walk_error(_):
        raise RuntimeError("Recovery tree unreadable")
    for directory,dirs,files in os.walk(root,followlinks=False,onerror=walk_error):
        for name in sorted(dirs+files):
            path=Path(directory)/name
            rel=path.relative_to(root).as_posix()
            mode=path.lstat().st_mode
            if stat.S_ISDIR(mode):
                items[rel]=("dir",0,"")
            elif stat.S_ISREG(mode) and path.stat().st_nlink==1:
                size=path.stat().st_size
                total+=size
                if total>MAX_BYTES:
                    raise RuntimeError("Recovery tree size exceeded")
                digest=hashlib.sha256()
                with path.open("rb") as src:
                    for block in iter(lambda:src.read(1024*1024),b""):
                        digest.update(block)
                items[rel]=("file",size,digest.hexdigest())
            else:
                raise RuntimeError("Recovery tree contains unsafe entry")
            if len(items)>MAX_ENTRIES:
                raise RuntimeError("Recovery tree entry count exceeded")
    if not items:
        raise RuntimeError("Empty recovery tree")
    return items


def verify_tree(root,expected):
    if type(expected) is not dict or not expected or tree_manifest(root)!=expected:
        raise RuntimeError("Recovery manifest mismatch")


def copy_verified(source,destination,expected):
    if Path(destination).exists():
        raise RuntimeError("Recovery destination already exists")
    verify_tree(source,expected)
    shutil.copytree(source,destination,symlinks=False)
    verify_tree(destination,expected)


def sqlite_snapshot(source,target):
    source,target=Path(source),Path(target)
    if source.is_symlink() or not source.is_file() or target.exists():
        raise RuntimeError("Invalid identity backup path")
    fd=os.open(target,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
    os.close(fd)
    with closing(sqlite3.connect(source.resolve().as_uri()+"?mode=ro",uri=True)) as src:
        with closing(sqlite3.connect(target)) as dst:
            src.backup(dst)
            if dst.execute("PRAGMA integrity_check").fetchall()!=[("ok",)]:
                raise RuntimeError("Identity backup integrity failure")


def start_existing(lab):
    if lab.running or not (lab.data/"PG_VERSION").is_file() or (lab.data/"postmaster.pid").exists():
        raise RuntimeError("Recovery requires a stopped initialized cluster")
    options=("-c listen_addresses='' -c unix_socket_permissions=0700"
             " -c unix_socket_directories="+str(lab.socket)+
             " -c password_encryption=scram-sha-256 -c log_statement=none -c log_min_error_statement=panic")
    lab.running=True
    lab.require_ok(lab.run(["pg_ctl","-D",str(lab.data),"-l",str(lab.root/"postgres.log"),
        "-o",options,"-w","start"],timeout=90),"recovered cluster start")


def run(root,bins,observer=None):
    a,b=TENANTS
    src_root=root/"source"
    src_root.mkdir(mode=0o700)
    dst_root=root/"restored"
    dst_root.mkdir(mode=0o700)
    source=Lab(src_root,bins)
    restored=Lab(dst_root,bins)
    count=0
    def check(label,condition):
        nonlocal count
        if not condition:
            raise RuntimeError("IND34B1_"+label+" failed")
        count+=1
        print("IND34B1_"+label+"=PASS",flush=True)

    def reject(label,fn,error):
        try:
            fn()
        except error:
            check(label,True)
        else:
            check(label,False)

    try:
        source.start()
        source.migrate()
        for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2)):
            source.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
        keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in TENANTS}
        read_keys={r:secrets.token_urlsafe(32) for r in READERS}
        for t,r in zip(TENANTS,READERS):
            key,pw=keys[t],read_keys[r]
            if not TOKEN.fullmatch(pw):
                raise RuntimeError("Invalid synthetic credential")
            source.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('{t}',0,decode('{key.key.hex()}','hex'));",expected=["1"])
            source.sql(BOOTSTRAP,f"ALTER ROLE {r} LOGIN PASSWORD '{pw}'; INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{t}','{r}');")
        def reader(lab):
            return SocketFamilyReader(ScopedSocket(lab.bins,lab.socket,"read",read_keys))
        def writer(lab):
            return ScopedSocket(lab.bins,lab.socket,"execute",{r:lab.credentials[r] for r in RUNTIME[:2]})
        signer=DocumentSigner(keys)
        wr=writer(source)
        def send(client,p):
            t=p.review.tenant
            return client.sql(RUNTIME[TENANTS.index(t)],tx(t,statement(p)))
        for t,n in ((a,1),(a,2),(b,1)):
            source.sql(BOOTSTRAP,tx(t,f"SELECT qrp_doc33.create_fixture_revision('{ident('D',n)}',1,"
                f"'{ident('R',n)}','procedimento','DEMO-QA','DEMO-AUTHOR','{ident('C',n)}',"
                "(clock_timestamp() AT TIME ZONE 'UTC')::date)"),expected=["created"])
        mfa,audit,vault=(secrets.token_bytes(32) for _ in range(3))
        ring=KeyRing([vault])
        identity=src_root/"identity.sqlite"
        genesis=initialize_document_reconciliation(identity,mfa,ring,key_id(vault),audit)
        now=int(time.time())-6*STEP
        def store_at(path,anchor,db_reader):
            return DocumentReconciliationStore(path,mfa,ring,audit,anchor,signer=signer,
                receipt_reader=db_reader,clock=lambda:now)
        store=store_at(identity,genesis,reader(source))
        store.register_tenant(a)
        def account(name,role):
            nonlocal now
            password=secrets.token_urlsafe(32)
            en=store.provision(a,name,role,password,("auditorias-qualidade",))
            seed=base64.b32decode(en.manual_seed)
            store.activate(a,name,password,totp_at(seed,now//STEP))
            now+=STEP
            return store.login(a,name,password,totp_at(seed,now//STEP)),seed
        author,_=account("DEMO-AUTHOR","analista")
        reviewer,seed=account("DEMO-REVIEWER","gestor")
        def accepted(n):
            nonlocal now
            i=store.request_review(author,"doc-approve",ident("R",n),1)["intencao_demo"]
            now+=STEP
            store.decide_review(reviewer,i,"accepted",True,totp_at(seed,now//STEP))
            return i
        before,after=accepted(1),accepted(2)
        now=int(time.time())
        p=store.prepare_document(reviewer,before)
        check("PRE_CUTOFF_MFA_COMMIT",send(wr,p)==["committed"])
        check("PRE_CUTOFF_CONFIRMED",store.reconcile_document(reviewer,before)["reconciliacao_sintetica"]=="confirmed")
        store.prepare_document(reviewer,after)
        rb=Review(b,ident("R",1),"doc-approve",1,before,secrets.token_hex(16),secrets.token_hex(32),
                  "DEMO-AUTHOR","DEMO-REVIEWER","accepted")
        check("B_SAME_INTENT_COMMIT",send(wr,signer.issue(rb,now,now+20))==["committed"])
        source.sql(BOOTSTRAP,"SELECT qrp_doc33.revoke_key('DEMO-B',1);",expected=["t"])
        check("B_REVOKED_RECEIPT_VISIBLE",reader(source).read_receipt(b,before).review==rb)
        cutoff=store.verify_integrity()
        if observer is not None:
            observer.capture_cutoff(source,reader(source),cutoff,before,after)
        source.stop()
        check("SOURCE_STOPPED",not source.running and not (source.data/"postmaster.pid").exists())
        backup=root/"backup"
        backup.mkdir(mode=0o700)
        pg_manifest=tree_manifest(source.data)
        copy_verified(source.data,backup/"pgdata",pg_manifest)
        sqlite_snapshot(identity,backup/"identity.sqlite")
        manifest=tree_manifest(backup)
        check("BACKUP_VERIFIED",bool(manifest))
        # Controlled tampering must be detected before restore starts.
        version=backup/"pgdata"/"PG_VERSION"
        original=version.read_bytes()
        version.write_bytes(original+b"corruption")
        reject("CORRUPTION_REJECTED",lambda:verify_tree(backup,manifest),RuntimeError)
        version.write_bytes(original)
        verify_tree(backup,manifest)
        check("BACKUP_REVERIFIED",True)

        # Demonstrate a committed point after the frozen backup, then stop
        # the original. Do not present these later writes as recoverable.
        start_existing(source)
        now=int(time.time())
        p2=store.prepare_document(reviewer,after)
        check("POST_CUTOFF_COMMIT",send(wr,p2)==["committed"])
        check("POST_CUTOFF_CONFIRMED",store.reconcile_document(reviewer,after)["reconciliacao_sintetica"]=="confirmed")
        latest=store.verify_integrity()
        check("LATEST_ANCHOR_DIFFERS",latest!=cutoff)
        if observer is not None:
            observer.capture_latest(source,reader(source),latest)
        source.stop()

        begin=time.perf_counter_ns()
        verify_tree(backup,manifest)
        copy_verified(backup/"pgdata",restored.data,pg_manifest)
        recovered_identity=dst_root/"identity.sqlite"
        shutil.copy2(backup/"identity.sqlite",recovered_identity)
        check("RESTORED_IDENTITY_BYTES_MATCH",hashlib.sha256(recovered_identity.read_bytes()).hexdigest()==manifest["identity.sqlite"][2])
        restored.credentials=dict(source.credentials)
        start_existing(restored)
        check("PRIVATE_SOCKET_ONLY",restored.sql(BOOTSTRAP,"SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')='';")==["t"])
        check("PRE_CUTOFF_REVOCATION_PRESERVED",restored.sql(BOOTSTRAP,
            "SELECT key_state||':'||(secret_key IS NULL)::text FROM qrp_doc33.signing_keys WHERE tenant_id='DEMO-B';")==["revoked:true"])
        # Quarantine before any recovered user-facing query: no restored
        # signing key remains usable and all document writer logins disabled.
        restored.sql(BOOTSTRAP,"SELECT qrp_doc33.revoke_key('DEMO-A',1); ALTER ROLE qrp_demo_a NOLOGIN; ALTER ROLE qrp_demo_b NOLOGIN;",expected=["t"])
        check("QUARANTINE_NO_ACTIVE_KEYS",restored.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signing_keys WHERE key_state='active';")==["0"])
        check("WRITER_LOGINS_DISABLED",restored.sql(BOOTSTRAP,"SELECT count(*) FROM pg_roles WHERE rolname IN ('qrp_demo_a','qrp_demo_b') AND rolcanlogin;")==["0"])
        reject("RECOVERED_WRITER_DENIED",lambda:send(writer(restored),p2),RuntimeError)
        rd=reader(restored)
        # An independently retained newer checkpoint must NOT be silently
        # replaced by the older backup checkpoint.
        reject("NEWER_ANCHOR_REJECTS_OLD_IDENTITY",lambda:store_at(recovered_identity,latest,rd).verify_integrity(),Unavailable)
        recovered=store_at(recovered_identity,cutoff,rd)
        check("EXPLICIT_CUTOFF_ANCHOR_VERIFIED",recovered.verify_integrity()==cutoff)
        check("RECOVERED_PRE_CUTOFF_CONFIRMED",recovered.reconcile_document(reviewer,before)["reconciliacao_sintetica"]=="confirmed")
        observed=recovered.reconcile_document(reviewer,after)
        check("POST_CUTOFF_NOT_OBSERVED",observed["reconciliacao_sintetica"]=="not_observed" and not observed["rollback_confirmado"])
        check("B_ISOLATED_RECOVERED",rd.read_receipt(b,before).review==rb)
        check("A_ISOLATED_RECOVERED",rd.read_receipt(a,before).review==p.review)
        check("EXACT_RESTORED_RECEIPTS",restored.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;")==["2"])
        check("POST_CUTOFF_DRAFT_PRESERVED",restored.sql(BOOTSTRAP,f"SELECT state FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND record_id='{ident('R',2)}';")==["rascunho"])
        check("FORCED_RLS_PRESERVED",restored.sql(BOOTSTRAP,"SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='qrp_doc33' AND c.relname IN ('families','revisions','receipts','signed_receipts') AND c.relrowsecurity AND c.relforcerowsecurity;")==["4"])
        check("AUDIT_CHAIN_AFTER_RESTORE",recovered.verify_integrity()==recovered.checkpoint)
        if observer is not None:
            observer.compare_restored(restored,rd)
        print("IND34B1_RESTORE_AND_VALIDATE_MS="+str(round((time.perf_counter_ns()-begin)/1_000_000,3)),flush=True)
        print("IND34B1_POST_CUTOFF_LOST_OPERATIONS=1",flush=True)
        print("IND34B1_CASES="+str(count),flush=True)
    finally:
        try:
            restored.stop()
        finally:
            source.stop()


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp34b1-",dir="/tmp") as tmp:
        run(Path(tmp),pg_binaries())
    print("IND34B1_DISPOSABLE_CLUSTERS_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND34B1 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND34B1 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
