"""IND32-B: PostgreSQL storage/receipt tests using the IND25 disposable lab."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile

from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, pg_binaries

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "db/ind32b/001_quality_storage.sql"


def tests(lab):
    a, b, unmapped = RUNTIME
    r, l, e = ("qrp_quality.records", "qrp_quality.audit_links", "qrp_quality.events")
    nc = "DEMO-R-" + f"{1:032x}"
    doc = "DEMO-R-" + f"{2:032x}"
    audit = "DEMO-R-" + f"{3:032x}"
    a_only = "DEMO-R-" + f"{4:032x}"
    new = "DEMO-R-" + f"{5:032x}"

    def op(n):
        return "DEMO-E-" + f"{n:032x}"

    def tx(tenant, body):
        if tenant not in ("DEMO-A", "DEMO-B", ""):
            raise ValueError("Unexpected synthetic tenant")
        return "BEGIN; SET LOCAL qualityrpa.tenant='" + tenant + "';\n" + body + "\nCOMMIT;"

    def add(tenant, kind, record, n):
        return (f"INSERT INTO {r}(tenant_id,kind,record_id,operation_id) "
                f"VALUES ('{tenant}','{kind}','{record}','{op(n)}');")

    def link(tenant, source, kind, target, n):
        return (f"INSERT INTO {l}(tenant_id,audit_id,target_kind,target_id,operation_id) "
                f"VALUES ('{tenant}','{source}','{kind}','{target}','{op(n)}');")

    counts = f"SELECT count(*) FROM {r}; SELECT count(*) FROM {l}; SELECT count(*) FROM {e};"
    c = lab.check
    c("Q32_SOCKET_ONLY", BOOTSTRAP, "SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')='';", expected=["t"])
    c("Q32_FORCE_RLS", BOOTSTRAP, "SELECT count(*)=3 AND bool_and(relrowsecurity AND relforcerowsecurity) FROM pg_class "
      "WHERE oid IN ('qrp_quality.records'::regclass,'qrp_quality.audit_links'::regclass,'qrp_quality.events'::regclass);", expected=["t"])
    c("Q32_SEED_A", a, tx("DEMO-A", add("DEMO-A", "nc", nc, 1)+add("DEMO-A", "document", doc, 2)
      +add("DEMO-A", "audit", audit, 3)+add("DEMO-A", "nc", a_only, 4)))
    c("Q32_SEED_B_SAME_IDS", b, tx("DEMO-B", add("DEMO-B", "nc", nc, 1)+add("DEMO-B", "document", doc, 2)+add("DEMO-B", "audit", audit, 3)))
    c("Q32_INITIAL_STATES", a, tx("DEMO-A", f"SELECT kind||':'||initial_state||':'||version FROM {r} WHERE record_id <> '{a_only}' ORDER BY kind;"),
      expected=["audit:planejada:1", "document:rascunho:1", "nc:aberta:1"])
    c("Q32_LINK_NC_AND_DOCUMENT_A", a, tx("DEMO-A", link("DEMO-A",audit,"nc",nc,5)+link("DEMO-A",audit,"document",doc,6)))
    c("Q32_LINK_B_SAME_IDS", b, tx("DEMO-B", link("DEMO-B",audit,"nc",nc,5)))
    c("Q32_READ_A_UNFILTERED", a, tx("DEMO-A", counts), expected=["4","2","6"])
    c("Q32_READ_B_UNFILTERED", b, tx("DEMO-B", counts), expected=["3","1","4"])
    c("Q32_EVENT_CODES", a, tx("DEMO-A", f"SELECT event_code||':'||count(*) FROM {e} GROUP BY event_code ORDER BY event_code;"), expected=["created:4","linked:2"])
    c("Q32_NO_CONTEXT", a, counts, expected=["0","0","0"])
    c("Q32_EMPTY_CONTEXT", a, tx("", counts), expected=["0","0","0"])
    c("Q32_FORGED_CONTEXT", a, tx("DEMO-B", counts), expected=["0","0","0"])
    c("Q32_UNMAPPED_LOGIN", unmapped, tx("DEMO-A", counts), expected=["0","0","0"])
    c("Q32_INSERT_OTHER_TENANT", a, tx("DEMO-A", add("DEMO-B","nc",new,7)), error="42501")
    c("Q32_INSERT_WITHOUT_CONTEXT", a, add("DEMO-A","nc",new,7), error="42501")
    c("Q32_LINK_OTHER_TENANT", a, tx("DEMO-A", link("DEMO-B",audit,"document",doc,7)), error="42501")
    c("Q32_CROSS_TENANT_COMPOSITE_FK", b, tx("DEMO-B", link("DEMO-B",audit,"nc",a_only,7)), error="23503")
    c("Q32_CROSS_KIND_COMPOSITE_FK", a, tx("DEMO-A", link("DEMO-A",audit,"document",nc,7)), error="23503")
    c("Q32_AUDIT_SOURCE_KIND_FK", a, tx("DEMO-A", link("DEMO-A",nc,"document",doc,7)), error="23503")
    c("Q32_UNKNOWN_KIND", a, tx("DEMO-A", add("DEMO-A","other",new,7)), error="23514")
    c("Q32_DUPLICATE_RECORD", a, tx("DEMO-A", add("DEMO-A","nc",nc,7)), error="23505")
    c("Q32_DUPLICATE_OPERATION_ATOMIC", a, tx("DEMO-A", add("DEMO-A","nc",new,1)), error="23505")
    c("Q32_DUPLICATE_OP_LINK_ATOMIC", a, tx("DEMO-A", link("DEMO-A",audit,"nc",a_only,1)), error="23505")
    c("Q32_NO_PARTIAL_AFTER_CONFLICT", a, tx("DEMO-A", counts), expected=["4","2","6"])
    c("Q32_ROLLBACK_RECORD_AND_EVENT", a, "BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "+add("DEMO-A","nc",new,7)+"ROLLBACK; "+tx("DEMO-A",counts), expected=["4","2","6"])
    c("Q32_ROLLBACK_LINK_AND_EVENT", a, "BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "+link("DEMO-A",audit,"nc",a_only,7)+"ROLLBACK; "+tx("DEMO-A",counts), expected=["4","2","6"])
    c("Q32_EVENT_INSERT_DENIED", a, tx("DEMO-A", f"INSERT INTO {e}(tenant_id,operation_id,record_kind,record_id,event_code) VALUES ('DEMO-A','{op(8)}','nc','{nc}','created');"), error="42501")
    c("Q32_EVENT_UPDATE_DENIED", a, tx("DEMO-A", f"UPDATE {e} SET event_code='linked';"), error="42501")
    c("Q32_EVENT_DELETE_DENIED", a, tx("DEMO-A", f"DELETE FROM {e};"), error="42501")
    c("Q32_RECORD_UPDATE_DENIED", a, tx("DEMO-A", f"UPDATE {r} SET version=2;"), error="42501")
    c("Q32_RECORD_STATE_INSERT_DENIED", a, tx("DEMO-A", f"INSERT INTO {r}(tenant_id,kind,record_id,operation_id,version) VALUES ('DEMO-A','nc','{new}','{op(8)}',1);"), error="42501")
    c("Q32_LINK_DELETE_DENIED", a, tx("DEMO-A", f"DELETE FROM {l};"), error="42501")
    c("Q32_TRUNCATE_DENIED", a, f"TRUNCATE {r};", error="42501")
    c("Q32_RLS_DISABLE_DENIED", a, f"ALTER TABLE {r} DISABLE ROW LEVEL SECURITY;", error="42501")
    c("Q32_RLS_OFF_FAIL_CLOSED", a, "SET row_security=off; "+counts, error="42501")
    c("Q32_OWNER_SCOPE_EMPTY", BOOTSTRAP, "SET ROLE qrp_owner; "+counts, expected=["0","0","0"])
    c("Q32_ROLE_ESCALATION_DENIED", a, "SET ROLE qrp_owner;", error="42501")
    c("Q32_COMMIT_CLEARS_CONTEXT", a, tx("DEMO-A",counts)+counts, expected=["4","2","6","0","0","0"])
    c("Q32_SUSPEND_A", BOOTSTRAP, "UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    c("Q32_SUSPENDED_READ", a, tx("DEMO-A",counts), expected=["0","0","0"])
    c("Q32_SUSPENDED_WRITE", a, tx("DEMO-A",add("DEMO-A","nc",new,8)), error="42501")
    c("Q32_B_PRESERVED", b, tx("DEMO-B",counts), expected=["3","1","4"])


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32-", dir="/tmp") as tmp:
        lab = Lab(tmp, pg_binaries())
        try:
            lab.start()
            lab.migrate()  # known independent synthetic tenant registry
            sql = MIGRATION.read_text(encoding="utf-8")
            lab.check("Q32_MIGRATION_GUARD", BOOTSTRAP, sql, error="P0001")
            lab.check("Q32_MIGRATION", BOOTSTRAP, "SET qualityrpa.ind32b_disposable='yes';\n" + sql)
            tests(lab)
        finally:
            lab.stop()
        print("IND32B_POSTGRES_CASES=" + str(lab.passed), flush=True)
    print("IND32B_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired) as exc:
        print(str(exc) if isinstance(exc, RuntimeError) else "IND32B lab execution failed", file=sys.stderr)
        sys.exit(1)
