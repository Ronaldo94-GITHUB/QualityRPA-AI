"""IND33-B1 privileged synthetic fixtures only; never a live writer."""
from concurrent.futures import ThreadPoolExecutor
from datetime import date
from pathlib import Path
import os
import secrets
import sys
import tempfile

from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, TOKEN, Lab, pg_binaries
from scripts.ci_quality_storage import MIGRATION
from scripts.ci_quality_execution import C3
from scripts.ci_quality_approval_proof import D1
from scripts.ci_quality_versioned_proof import D3
from scripts.ci_quality_scoped_roles import D4, READERS, ScopedSocket

B1 = Path(__file__).resolve().parents[1] / "db/ind33b/001_document_families.sql"
MIGRATIONS = (("ind32b", MIGRATION), ("ind32c3", C3), ("ind32d1", D1),
              ("ind32d3", D3), ("ind32d4", D4), ("ind33b", B1))
TENANTS = ("DEMO-A", "DEMO-B")


def tx(tenant, body, rollback=False):
    if tenant not in (*TENANTS, ""):
        raise ValueError("Only synthetic contexts")
    return f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; {body}; " + ("ROLLBACK;" if rollback else "COMMIT;")


def ident(kind, number):
    if kind not in ("D", "R", "C", "") or type(number) is not int or not 0 <= number < 2**128:
        raise ValueError("Invalid synthetic identity")
    return (f"DEMO-{kind}-" if kind else "") + f"{number:032x}"


def day(number):
    if type(number) is not int or not 1 <= number <= 31:
        raise ValueError("Invalid fixture date")
    return date(2026, 12, number).isoformat()


def create(n, d, *, family=1, content=None, sector="DEMO-QA", typ="procedimento"):
    if sector not in ("DEMO-QA", "DEMO-OTHER") or typ not in ("procedimento", "instrucao"):
        raise ValueError("Invalid fixture metadata")
    return (f"SELECT qrp_doc33.create_fixture_revision('{ident('D',family)}',{n},'{ident('R',n)}',"
            f"'{typ}','{sector}','DEMO-AUTHOR','{ident('C',n if content is None else content)}','{day(d)}')")


def decide(n, i, command, version, d, *, author="DEMO-AUTHOR", reviewer="DEMO-REVIEWER"):
    if command not in ("doc-approve", "doc-reject", "doc-obsolete") or type(version) is not int or version not in (1, 2):
        raise ValueError("Invalid fixture decision")
    if author not in ("DEMO-AUTHOR", "DEMO-OTHER") or reviewer not in ("DEMO-REVIEWER", "DEMO-AUTHOR"):
        raise ValueError("Invalid fixture actor")
    return (f"SELECT qrp_doc33.decide_fixture_revision('{ident('D',1)}',{n},'{ident('R',n)}',"
            f"'{ident('',i)}','{command}',{version},'{author}','{reviewer}','{day(d)}')")


def run(lab):
    read_keys = {r: secrets.token_urlsafe(32) for r in READERS}
    for tenant, role in zip(TENANTS, READERS):
        password = read_keys[role]
        if not TOKEN.fullmatch(password):
            raise RuntimeError("Invalid fixture credential")
        lab.sql(BOOTSTRAP, f"ALTER ROLE {role} LOGIN PASSWORD '{password}'; "
                f"INSERT INTO qrp_private.receipt_reader_registry(tenant_id,db_login) VALUES ('{tenant}','{role}');")
    reader = ScopedSocket(lab.bins, lab.socket, "read", read_keys)
    a, b = TENANTS
    def check(label, body, result, tenant=a, rollback=False):
        lab.check("B1_"+label, BOOTSTRAP, tx(tenant, body, rollback), expected=[result])
    def states(tenant):
        return (f"SELECT string_agg(revision||':'||state||':'||version, ',' ORDER BY revision) "
                f"FROM qrp_doc33.revisions WHERE tenant_id='{tenant}'")
    def global_check(label, sql, expected):
        lab.check("B1_"+label, BOOTSTRAP, sql, expected=[expected])
    check("FIRST_MUST_BE_ONE", create(2,1), "denied")
    check("A_CREATE_1", create(1,1), "created")
    check("B_SAME_IDS", create(1,1), "created", b)
    lab.check("B1_DUPLICATE_RECORD_ROLLBACK", BOOTSTRAP, tx(a,create(1,1,family=2)), error="23505")
    global_check("NO_EMPTY_FAMILY_AFTER_COLLISION", "SELECT count(*) FROM qrp_doc33.families WHERE tenant_id='DEMO-A'", "1")
    check("CREATE_REPLAY", create(1,1), "replay")
    check("CREATE_TAMPER", create(1,1,content=9), "denied")
    check("NO_SECOND_DRAFT", create(2,2), "denied")
    check("SELF_APPROVE_DENIED", decide(1,1,"doc-approve",1,2,reviewer="DEMO-AUTHOR"), "denied")
    check("WRONG_AUTHOR_DENIED", decide(1,1,"doc-approve",1,2,author="DEMO-OTHER"), "denied")
    check("A_APPROVE_1", decide(1,1,"doc-approve",1,2), "committed")
    check("B_SAME_INTENT", decide(1,1,"doc-approve",1,2), "committed", b)
    check("NO_SKIP", create(3,3), "denied")
    check("DATE_REGRESSION", create(2,1), "denied")
    check("SECTOR_MISMATCH", create(2,3,sector="DEMO-OTHER"), "denied")
    check("TYPE_MISMATCH", create(2,3,typ="instrucao"), "denied")
    check("A_CREATE_2", create(2,3), "created")
    check("OBSOLETE_DRAFT_DENIED", decide(2,2,"doc-obsolete",2,4), "denied")
    check("ROLLBACK_APPROVAL", decide(2,2,"doc-approve",1,4), "committed", rollback=True)
    global_check("ROLLBACK_STATES", states(a), "1:vigente:2,2:rascunho:1")
    global_check("ROLLBACK_RECEIPT_ABSENT", "SELECT count(*) FROM qrp_doc33.receipts WHERE tenant_id='DEMO-A'", "1")
    check("ATOMIC_REPLACEMENT", decide(2,2,"doc-approve",1,4), "committed")
    global_check("REPLACEMENT_STATES", states(a), "1:substituida:3,2:vigente:2")
    global_check("REPLACEMENT_RECEIPT", f"SELECT replaced_record FROM qrp_doc33.receipts WHERE tenant_id='DEMO-A' AND intent_id='{ident('',2)}'", ident("R",1))
    check("OLD_DECISION_REPLAY", decide(1,1,"doc-approve",1,2), "replay")
    check("NEW_DECISION_REPLAY", decide(2,2,"doc-approve",1,4), "replay")
    check("INTENT_TAMPER_DENIED", decide(2,2,"doc-approve",1,5), "denied")
    check("SUBSTITUTED_IMMUTABLE", decide(1,3,"doc-obsolete",2,5), "denied")
    check("CREATE_3", create(3,5), "created")
    check("REJECT_3", decide(3,3,"doc-reject",1,6), "committed")
    global_check("REJECTION_PRESERVES_CURRENT", states(a), "1:substituida:3,2:vigente:2,3:rejeitada:2")
    check("OBSOLETE_2", decide(2,4,"doc-obsolete",2,7), "committed")
    check("CREATE_4", create(4,8), "created")
    stmts = [decide(4,5,"doc-approve",1,9), decide(4,6,"doc-reject",1,9)]
    with ThreadPoolExecutor(max_workers=2) as pool:
        results = list(pool.map(lambda s: lab.sql(BOOTSTRAP,tx(a,s)), stmts))
    if sorted(results) != [["committed"], ["denied"]]:
        raise RuntimeError("Concurrent decisions failed")
    print("B1_CONCURRENT_EXACTLY_ONE=PASS", flush=True)
    lab.passed += 1
    global_check("CURRENT_UNIQUENESS", "SELECT (count(*)<=1)::text FROM qrp_doc33.revisions WHERE tenant_id='DEMO-A' AND state='vigente'", "true")
    global_check("EXACT_RECEIPTS", "SELECT count(*) FROM qrp_doc33.receipts WHERE tenant_id='DEMO-A'", "5")
    def read_check(label, role, tenant, query, expected=None, error=None):
        reader.sql(role,tx(tenant,query),expected=expected,error=error)
        lab.passed += 1
        print("B1_"+label+"=PASS",flush=True)
    read = f"SELECT * FROM qrp_doc33.read_family('{ident('D',1)}')"
    rows_a = ["1|"+ident("R",1)+"|substituida|3", "2|"+ident("R",2)+"|obsoleta|3",
              "3|"+ident("R",3)+"|rejeitada|2", "4|"+ident("R",4)+("|vigente|2" if results[0]==["committed"] else "|rejeitada|2")]
    rows_b = ["1|"+ident("R",1)+"|vigente|2"]
    read_check("A_READER",READERS[0],a,read,rows_a)
    read_check("B_READER_ISOLATED",READERS[1],b,read,rows_b)
    read_check("FORGED_TENANT",READERS[0],b,read,[])
    read_check("MISSING_TENANT",READERS[0],"",read,[])
    read_check("UNKNOWN_FAMILY",READERS[0],a,f"SELECT * FROM qrp_doc33.read_family('{ident('D',99)}')",[])
    read_check("DIRECT_TABLE_DENIED",READERS[0],a,"SELECT * FROM qrp_doc33.revisions",error="42501")
    read_check("READER_FIXTURE_DENIED",READERS[0],a,create(5,10),error="42501")
    read_check("READER_MUTATION_DENIED",READERS[0],a,"DELETE FROM qrp_doc33.revisions",error="42501")
    lab.check("B1_WRITER_FIXTURE_DENIED",RUNTIME[0],tx(a,create(5,10)),error="42501")
    lab.check("B1_WRITER_READ_DENIED",RUNTIME[0],tx(a,read),error="42501")
    lab.sql(BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("SUSPENDED_FIXTURE_DENIED",create(5,10),"denied")
    read_check("SUSPENDED_READER_DENIED",READERS[0],a,read,[])
    read_check("B_UNAFFECTED",READERS[1],b,read,rows_b)
    global_check("LEGACY_RECEIPTS_UNCHANGED","SELECT count(*) FROM qrp_transition.approvals","0")
    print("IND33B1_CASES="+str(lab.passed),flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp33b1-",dir="/tmp") as tmp:
        lab=Lab(tmp,pg_binaries())
        try:
            lab.start()
            lab.migrate()
            for flag,path in MIGRATIONS:
                if flag=="ind33b":
                    lab.check("B1_MIGRATION_GUARD", BOOTSTRAP, path.read_text(encoding="utf-8"), error="P0001")
                lab.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text(encoding="utf-8"))
            run(lab)
        finally:
            lab.stop()
    print("IND33B1_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND33B1 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND33B1 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
