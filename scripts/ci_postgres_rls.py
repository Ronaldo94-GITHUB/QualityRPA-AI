"""Real PostgreSQL IND25 tests. Fresh private Unix socket cluster; no external DSN.

Requires Linux, non-root and installed PostgreSQL >=16 server/client binaries.
Does not consume deployment credentials or modify system PostgreSQL services.
"""
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
MIGRATION = ROOT / "db/ind25/001_tenant_rls.sql"
DATABASE = "qualityrpa_ind25"
BOOTSTRAP = "qrp_bootstrap"
RUNTIME = ("qrp_demo_a", "qrp_demo_b", "qrp_unmapped")
TOKEN = re.compile(r"[A-Za-z0-9_-]{43}")
LOGIN = re.compile(r"qrp_(bootstrap|demo_a|demo_b|unmapped)")


def process_env():
    # An explicit allowlist avoids PGHOST, PGOPTIONS, DATABASE_URL, remote
    # service files and unrelated deployment credentials inherited from CI.
    return {**{k: os.environ[k] for k in ("PATH", "HOME", "TMPDIR") if k in os.environ},
            "LC_ALL": "C", "LANG": "C"}


def pg_binaries():
    candidates = [p for p in Path("/usr/lib/postgresql").glob("*/bin")
                  if p.parent.name.isdecimal() and int(p.parent.name) >= 16
                  and all((p / c).is_file() for c in ("initdb","pg_ctl","psql","createdb","postgres"))]
    if not candidates:
        raise RuntimeError("Installed PostgreSQL >=16 binaries required")
    return max(candidates, key=lambda p: int(p.parent.name))


class Lab:
    def __init__(self, tmp, bins):
        self.root = Path(tmp)
        self.data = self.root / "data"
        self.socket = self.root / "socket"
        self.socket.mkdir(mode=0o700)
        self.bins = bins
        self.credentials = {role: secrets.token_urlsafe(32) for role in (BOOTSTRAP, *RUNTIME)}
        self.running = False
        self.passed = 0

    def run(self, command, *, stdin=None, role=None, timeout=40):
        env = process_env()
        if role is not None:
            env["PGPASSWORD"] = self.credentials[role]
        return subprocess.run([str(self.bins / command[0]), *command[1:]],
                              input=stdin, text=True, capture_output=True, env=env,
                              timeout=timeout, check=False)

    @staticmethod
    def require_ok(result, operation):
        if result.returncode:
            # Raw output could include credentials or SQL; report no raw fields.
            raise RuntimeError(operation + " failed (exit " + str(result.returncode) + ")")
        return result.stdout

    def start(self):
        password_file = self.root / "bootstrap.secret"
        fd = os.open(password_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="ascii") as out:
            out.write(self.credentials[BOOTSTRAP] + "\n")
        try:
            self.require_ok(self.run(["initdb", "-D", str(self.data), "--no-locale",
                "--encoding=UTF8", "--username=" + BOOTSTRAP,
                "--auth-local=scram-sha-256", "--auth-host=scram-sha-256",
                "--pwfile=" + str(password_file)], timeout=90), "initdb")
        finally:
            password_file.unlink(missing_ok=True)
        options = ("-c listen_addresses='' -c unix_socket_permissions=0700"
                   " -c unix_socket_directories=" + str(self.socket) +
                   " -c password_encryption=scram-sha-256 -c log_statement=none"
                   " -c log_min_error_statement=panic")
        self.running = True  # Also clean up a partially started cluster.
        self.require_ok(self.run(["pg_ctl", "-D", str(self.data), "-l",
            str(self.root / "postgres.log"), "-o", options, "-w", "start"], timeout=90), "pg_ctl start")
        self.require_ok(self.run(["createdb", "-h", str(self.socket), "-U", BOOTSTRAP,
            "--no-password", DATABASE], role=BOOTSTRAP), "createdb")

    def stop(self):
        if self.running:
            if not (self.data / "postmaster.pid").exists():
                self.running = False
                return
            result = self.run(["pg_ctl", "-D", str(self.data), "-m", "fast", "-w", "stop"], timeout=90)
            if result.returncode:
                result = self.run(["pg_ctl", "-D", str(self.data), "-m", "immediate", "-w", "stop"], timeout=90)
            self.require_ok(result, "pg_ctl stop")
            self.running = False

    def sql(self, role, sql, *, expected=None, error=None):
        if role not in self.credentials or not LOGIN.fullmatch(role):
            raise ValueError("Unknown synthetic database principal")
        result = self.run(["psql", "-X", "-qAt", "--no-password",
            "--set=ON_ERROR_STOP=1", "--set=VERBOSITY=verbose",
            "-h", str(self.socket), "-U", role, "-d", DATABASE],
            stdin=sql, role=role)
        if error is not None:
            if result.returncode == 0 or not re.search(r"ERROR:\s+" + re.escape(error) + r":", result.stderr):
                # Never dump SQL or server text; SQLSTATE is safe for diagnosis.
                states = re.findall(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5}):", result.stderr)
                raise RuntimeError("Expected SQLSTATE " + error + "; observed " + ",".join(states))
            return
        if result.returncode:
            states = re.findall(r"(?:ERROR|FATAL):\s+([0-9A-Z]{5}):", result.stderr)
            raise RuntimeError("Unexpected database failure; SQLSTATE=" + ",".join(states))
        actual = result.stdout.strip().splitlines()
        if expected is not None and actual != expected:
            raise RuntimeError("Unexpected database result (contents withheld)")
        return actual

    def check(self, label, role, sql, *, expected=None, error=None):
        try:
            self.sql(role, sql, expected=expected, error=error)
        except Exception as exc:
            raise RuntimeError(label + " failed: " + str(exc)) from None
        self.passed += 1
        print(label + "=PASS", flush=True)

    def migrate(self):
        self.sql(BOOTSTRAP, "SET qualityrpa.ind25_disposable='yes';\n" + MIGRATION.read_text(encoding="utf-8"))
        for role in RUNTIME:
            value = self.credentials[role]
            if not TOKEN.fullmatch(value) or not LOGIN.fullmatch(role):
                raise RuntimeError("Invalid generated fixture")
            # Only locally generated restricted alphabet values. Never log SQL.
            self.sql(BOOTSTRAP, f"CREATE ROLE {role} LOGIN INHERIT NOSUPERUSER NOCREATEDB "
                     f"NOCREATEROLE NOREPLICATION NOBYPASSRLS PASSWORD '{value}'; "
                     f"GRANT qrp_runtime TO {role};")
        self.sql(BOOTSTRAP, "INSERT INTO qrp_private.tenant_registry(tenant_id,db_login) "
                 "VALUES ('DEMO-A','qrp_demo_a'),('DEMO-B','qrp_demo_b');")

    def tests(self):
        a,b,u = RUNTIME
        r = "qrp_pilot.records"
        e = "qrp_pilot.record_events"
        record = "DEMO-R-" + secrets.token_hex(16)
        only_a = "DEMO-R-" + secrets.token_hex(16)
        event = "DEMO-E-" + secrets.token_hex(16)

        def tx(tenant, body):
            if tenant not in ("DEMO-A","DEMO-B",""):
                raise ValueError("Only synthetic fixture contexts")
            return "BEGIN; SET LOCAL qualityrpa.tenant='" + tenant + "';\n" + body + "\nCOMMIT;"

        def insert(tenant, identifier, owner="DEMO-USER", module="estoque"):
            return (f"INSERT INTO {r}(tenant_id,module,record_id,owner_demo) "
                    f"VALUES ('{tenant}','{module}','{identifier}','{owner}');")

        def add_event(tenant, identifier, event_id=event, module="estoque"):
            return (f"INSERT INTO {e}(tenant_id,module,record_id,event_id,event_code) "
                    f"VALUES ('{tenant}','{module}','{identifier}','{event_id}','created');")

        count = f"SELECT count(*) FROM {r};"
        events = f"SELECT count(*) FROM {e};"
        c = self.check
        c("PG_SOCKET_SCRAM", BOOTSTRAP, "SELECT (inet_server_addr() IS NULL) AND "
          "(current_setting('listen_addresses')='') AND (current_setting('password_encryption')='scram-sha-256');",
          expected=["t"])
        c("PG_AUTH_RULES", BOOTSTRAP, "SELECT bool_and(auth_method='scram-sha-256' AND error IS NULL) FROM pg_hba_file_rules;",
          expected=["t"])
        c("PG_RESTRICTED_ROLES", BOOTSTRAP, "SELECT count(*)=5 AND bool_and(NOT rolsuper AND NOT rolbypassrls "
          "AND NOT rolcreatedb AND NOT rolcreaterole AND NOT rolreplication) FROM pg_roles "
          "WHERE rolname IN ('qrp_owner','qrp_runtime','qrp_demo_a','qrp_demo_b','qrp_unmapped');", expected=["t"])
        c("PG_PASSWORD_VERIFIERS", BOOTSTRAP, "SELECT count(*)=3 AND bool_and(rolpassword LIKE 'SCRAM-SHA-256$%') "
          "FROM pg_authid WHERE rolname IN ('qrp_demo_a','qrp_demo_b','qrp_unmapped');", expected=["t"])
        original = self.credentials[a]
        self.credentials[a] = secrets.token_urlsafe(32)
        try:
            result = self.run(["psql","-X","-qAt","--no-password","-h",str(self.socket),"-U",a,"-d",DATABASE],
                              stdin="SELECT 1;", role=a)
            if result.returncode == 0 or "password authentication failed" not in result.stderr:
                raise RuntimeError("Wrong password was not rejected")
        finally:
            self.credentials[a] = original
        self.passed += 1
        print("PG_WRONG_PASSWORD_DENIED=PASS", flush=True)
        c("PG_FORCED_RLS_TABLES", BOOTSTRAP, "SELECT count(*)=2 AND bool_and(relrowsecurity AND relforcerowsecurity) "
          "FROM pg_class WHERE oid IN ('qrp_pilot.records'::regclass,'qrp_pilot.record_events'::regclass);",expected=["t"])
        c("PG_DEFAULT_NO_OWNER_ACCESS", BOOTSTRAP, "SET ROLE qrp_owner; " + count + events, expected=["0","0"])
        c("PG_INSERT_A", a, tx("DEMO-A",insert("DEMO-A",record)+insert("DEMO-A",only_a)+add_event("DEMO-A",record)))
        c("PG_INSERT_B_SAME_ID", b, tx("DEMO-B",insert("DEMO-B",record)+add_event("DEMO-B",record)))
        c("PG_SELECT_A_WITHOUT_FILTER", a, tx("DEMO-A",f"SELECT DISTINCT tenant_id FROM {r};"+count+events),
          expected=["DEMO-A","2","1"])
        c("PG_SELECT_B_WITHOUT_FILTER", b, tx("DEMO-B",f"SELECT DISTINCT tenant_id FROM {r};"+count+events),
          expected=["DEMO-B","1","1"])
        c("PG_MISSING_CONTEXT", a, count+events, expected=["0","0"])
        c("PG_EMPTY_CONTEXT", a, tx("",count+events), expected=["0","0"])
        c("PG_FORGED_CONTEXT", a, tx("DEMO-B",count+events), expected=["0","0"])
        c("PG_UNMAPPED_LOGIN", u, tx("DEMO-A",count+events), expected=["0","0"])
        c("PG_CROSS_TENANT_SEARCH", a, tx("DEMO-A",f"SELECT count(*) FROM {r} WHERE tenant_id='DEMO-B';"),expected=["0"])
        c("PG_INSERT_WITHOUT_CONTEXT_DENIED", a, insert("DEMO-A", "DEMO-R-"+secrets.token_hex(16)), error="42501")
        c("PG_INSERT_CROSS_TENANT_DENIED", a, tx("DEMO-A",insert("DEMO-B","DEMO-R-"+secrets.token_hex(16))),error="42501")
        c("PG_INSERT_FORGED_CONTEXT_DENIED", a, tx("DEMO-B",insert("DEMO-B","DEMO-R-"+secrets.token_hex(16))),error="42501")
        c("PG_UPDATE_OWN", a, tx("DEMO-A",f"UPDATE {r} SET state='enviado' WHERE record_id='{record}' RETURNING state;"),
          expected=["enviado"])
        c("PG_UPDATE_OTHER_HIDDEN", a, tx("DEMO-A",f"WITH changes AS (UPDATE {r} SET state='enviado' "
          "WHERE tenant_id='DEMO-B' RETURNING 1) SELECT count(*) FROM changes;"),expected=["0"])
        c("PG_UPDATE_TENANT_COLUMN_DENIED", a, tx("DEMO-A",f"UPDATE {r} SET tenant_id='DEMO-B';"),error="42501")
        c("PG_B_ROW_PRESERVED", b, tx("DEMO-B",f"SELECT state FROM {r} WHERE record_id='{record}';"),expected=["rascunho"])
        c("PG_EVENT_CROSS_TENANT_DENIED", a, tx("DEMO-A",add_event("DEMO-B",record)),error="42501")
        c("PG_COMPOSITE_FK_DENIES_CROSS_REFERENCE", b, tx("DEMO-B",add_event("DEMO-B",only_a)),error="23503")
        c("PG_COMPOSITE_FK_DENIES_CROSS_MODULE", a, tx("DEMO-A",add_event("DEMO-A",record,module="pcp")),error="23503")
        c("PG_EVENT_MUTATION_DENIED", a, tx("DEMO-A",f"UPDATE {e} SET event_code='reviewed';"),error="42501")
        c("PG_DELETE_DENIED", a, tx("DEMO-A",f"DELETE FROM {r};"),error="42501")
        c("PG_TRUNCATE_DENIED", a, f"TRUNCATE {r};",error="42501")
        c("PG_REGISTRY_READ_DENIED", a, "SELECT * FROM qrp_private.tenant_registry;",error="42501")
        c("PG_REGISTRY_WRITE_DENIED", a, "UPDATE qrp_private.tenant_registry SET active=false;",error="42501")
        c("PG_DDL_DENIED", a, "CREATE TABLE qrp_pilot.forbidden(id int);",error="42501")
        c("PG_TEMP_DDL_DENIED", a, "CREATE TEMPORARY TABLE forbidden(id int);",error="42501")
        c("PG_RLS_DISABLE_DENIED", a, f"ALTER TABLE {r} DISABLE ROW LEVEL SECURITY;",error="42501")
        c("PG_ROW_SECURITY_OFF_FAIL_CLOSED", a, "SET row_security=off; "+count,error="42501")
        c("PG_ROLE_ESCALATION_DENIED", a, "SET ROLE qrp_owner;",error="42501")
        c("PG_OTHER_LOGIN_ROLE_DENIED", a, "SET ROLE qrp_demo_b;",error="42501")
        c("PG_SESSION_AUTHORIZATION_DENIED", a, "SET SESSION AUTHORIZATION qrp_demo_b;",error="42501")
        c("PG_SET_GROUP_ROLE_CANNOT_SPOOF", a, "SET ROLE qrp_runtime; "+tx("DEMO-B",count),expected=["0"])
        c("PG_SET_GROUP_ROLE_OWN_SCOPE", a, "SET ROLE qrp_runtime; "+tx("DEMO-A",count),expected=["2"])
        c("PG_SAME_CONNECTION_COMMIT_CLEARS_CONTEXT", a, tx("DEMO-A",count)+count+tx("DEMO-B",count)+count,
          expected=["2","0","0","0"])
        c("PG_SAME_CONNECTION_ROLLBACK_CLEARS_CONTEXT", a,
          "BEGIN; SET LOCAL qualityrpa.tenant='DEMO-A'; "+count+"ROLLBACK; "+count,expected=["2","0"])
        c("PG_SESSION_CONTEXT_CANNOT_ACCESS_OTHER_TENANT", a,
          "SET qualityrpa.tenant='DEMO-A'; "+tx("DEMO-B",count)+"DISCARD ALL; "+count,expected=["0","0"])
        c("PG_TENANT_SUSPENSION", BOOTSTRAP, "UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
        c("PG_SUSPENDED_READ_DENIED", a,tx("DEMO-A",count+events),expected=["0","0"])
        c("PG_SUSPENDED_WRITE_DENIED", a,tx("DEMO-A",insert("DEMO-A","DEMO-R-"+secrets.token_hex(16))),error="42501")
        c("PG_OTHER_TENANT_UNAFFECTED", b,tx("DEMO-B",count+events),expected=["1","1"])
        c("PG_TENANT_REACTIVATION", BOOTSTRAP,"UPDATE qrp_private.tenant_registry SET active=true WHERE tenant_id='DEMO-A';")
        c("PG_REACTIVATED_OWN_ONLY", a,tx("DEMO-A",count+events),expected=["2","1"])
        c("PG_CONSTRAINT_PRESERVES_REVIEW_SEPARATION", a,tx("DEMO-A",f"UPDATE {r} SET state='validado_demo', "
          f"reviewer_demo='DEMO-USER' WHERE record_id='{record}';"),error="23514")
        c("PG_OWNER_FORCED_RLS_AFTER_DATA", BOOTSTRAP,"SET ROLE qrp_owner; "+count+events,expected=["0","0"])


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise RuntimeError("Linux non-root disposable runner required")
    bins = pg_binaries()
    with tempfile.TemporaryDirectory(prefix="qrp25-", dir="/tmp") as tmp:
        lab = Lab(tmp,bins)
        try:
            lab.start()
            # A migration without the explicit disposable marker must refuse.
            lab.check("PG_MIGRATION_GUARD", BOOTSTRAP, MIGRATION.read_text(encoding="utf-8"),error="P0001")
            lab.migrate()
            lab.tests()
        finally:
            lab.stop()
        print("IND25_POSTGRES_CASES=" + str(lab.passed))
        print("IND25_POSTGRES_SYNTHETIC_RLS=PASS")
    print("IND25_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    try:
        main()
    except (OSError,RuntimeError,ValueError,subprocess.TimeoutExpired) as exc:
        # No subprocess output or credential-bearing command line.
        if isinstance(exc,RuntimeError):
            print(str(exc),file=sys.stderr)
        else:
            print("IND25 lab setup or execution failed",file=sys.stderr)
        sys.exit(1)
