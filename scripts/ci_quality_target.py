"""IND32-C2 genuine local PostgreSQL reads with real synthetic MFA sessions."""
import base64
from pathlib import Path
import os
import re
import secrets
import subprocess
import sys
import tempfile

from app.identity import Forbidden, Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_review import RECORD
from app.quality_target import QualityTargetStore, TargetSnapshot, initialize_quality_target
from app.secret_vault import KeyRing, key_id
from scripts.ci_postgres_rls import BOOTSTRAP, RUNTIME, Lab, pg_binaries
from scripts.ci_quality_storage import MIGRATION


class SocketTargetReader:
    """Fixed lab login map. No DSN, SQL text, tenant or role from an HTTP caller."""

    def __init__(self, lab):
        self.lab = lab
        self.calls = 0

    def read(self, tenant, kind, record):
        logins = {"DEMO-A": RUNTIME[0], "DEMO-B": RUNTIME[1]}
        if type(tenant) is not str or tenant not in logins or type(kind) is not str or kind not in ("nc", "document", "audit") or type(record) is not str or not RECORD.fullmatch(record):
            raise Unavailable()
        role = logins[tenant]
        # Values have a closed ASCII grammar above; no free-form SQL fields.
        # Read-only tx and RLS bound to the authenticated PostgreSQL login.
        query = (f"BEGIN READ ONLY; SET LOCAL qualityrpa.tenant='{tenant}'; "
                 "SELECT session_user||':'||current_setting('transaction_read_only')||':'||current_setting('row_security'); "
                 "SELECT tenant_id||':'||kind||':'||record_id||':'||version||':'||initial_state "
                 f"FROM qrp_quality.records WHERE tenant_id='{tenant}' AND kind='{kind}' AND record_id='{record}'; COMMIT;")
        self.calls += 1
        lines = self.lab.sql(role, query)
        if not isinstance(lines, list) or not lines or lines[0] != role + ":on:on" or len(lines) > 2:
            raise Unavailable()
        if len(lines) == 1:
            return None
        parts = lines[1].split(":")
        if len(parts) != 5 or not re.fullmatch(r"[1-9][0-9]{0,8}", parts[3]):
            raise Unavailable()
        return TargetSnapshot(parts[0], parts[1], parts[2], int(parts[3]), parts[4])


def run(lab, root):
    reader = SocketTargetReader(lab)
    path = Path(root) / "identity.sqlite"
    mfa, audit_key, vault = (secrets.token_bytes(32) for _ in range(3))
    ring = KeyRing([vault])
    anchor = initialize_quality_target(path, mfa, ring, key_id(vault), audit_key)
    now = 1800000000
    store = QualityTargetStore(path, mfa, ring, audit_key, anchor, reader=reader, clock=lambda: now)
    nc, a_only, doc = ("DEMO-R-" + f"{n:032x}" for n in (1, 2, 3))
    modules = ("nao-conformidades", "auditorias-qualidade")
    for tenant in ("DEMO-A", "DEMO-B"):
        store.register_tenant(tenant)

    def account(tenant, name, role):
        nonlocal now
        password = secrets.token_urlsafe(32)
        enrol = store.provision(tenant, name, role, password, modules)
        seed = base64.b32decode(enrol.manual_seed)
        store.activate(tenant, name, password, totp_at(seed, now//STEP))
        now += STEP
        return store.login(tenant, name, password, totp_at(seed, now//STEP)), seed

    accounts = {}
    for tenant in ("DEMO-A", "DEMO-B"):
        accounts[tenant] = (account(tenant, "DEMO-AUTHOR", "analista"), account(tenant, "DEMO-REVIEWER", "gestor"))

    def seed(tenant, role, records):
        body = ""
        for n, (kind, record) in enumerate(records, 1):
            op = "DEMO-E-" + f"{n:032x}"
            body += f"INSERT INTO qrp_quality.records(tenant_id,kind,record_id,operation_id) VALUES ('{tenant}','{kind}','{record}','{op}');"
        lab.sql(role, f"BEGIN; SET LOCAL qualityrpa.tenant='{tenant}'; {body} COMMIT;")

    seed("DEMO-A", RUNTIME[0], [("nc", nc), ("nc", a_only), ("document", doc)])
    seed("DEMO-B", RUNTIME[1], [("nc", nc)])

    def approved(tenant, code, record, version=1, decision="accepted"):
        nonlocal now
        (author, _), (reviewer, ms) = accounts[tenant]
        intent = store.request_review(author, code, record, version)["intencao_demo"]
        now += STEP
        store.decide_review(reviewer, intent, decision, True, totp_at(ms, now//STEP))
        return intent, reviewer

    count = 0

    def check(label, fn, error=None):
        nonlocal count
        try:
            result = fn()
            if error is not None or result is False:
                raise RuntimeError(label + " failed")
        except (Forbidden, Unavailable) as exc:
            if error is None or not isinstance(exc, error):
                raise RuntimeError(label + " failed") from None
        count += 1
        print(label + "=PASS", flush=True)

    aid, ar = approved("DEMO-A", "nc-cancel", nc)
    bid, br = approved("DEMO-B", "nc-cancel", nc)
    check("C2_REAL_A_MATCH", lambda: store.observe(ar, aid)["somente_leitura"] is True)
    check("C2_REAL_B_SAME_ID_MATCH", lambda: store.observe(br, bid)["somente_leitura"] is True)
    before = reader.calls
    check("C2_CROSS_TENANT_INTENT_DENIED", lambda: store.observe(br, aid), Forbidden)
    check("C2_NO_QUERY_ON_DENIED_INTENT", lambda: reader.calls == before)
    missing, br = approved("DEMO-B", "nc-cancel", a_only)
    check("C2_OTHER_TENANT_RECORD_HIDDEN", lambda: store.observe(br, missing), Forbidden)
    stale, ar = approved("DEMO-A", "nc-cancel", nc, 2)
    check("C2_STALE_VERSION_DENIED", lambda: store.observe(ar, stale), Forbidden)
    wrong, ar = approved("DEMO-A", "nc-plan", nc)
    check("C2_WRONG_STATE_DENIED", lambda: store.observe(ar, wrong), Forbidden)
    docid, ar = approved("DEMO-A", "doc-approve", doc)
    check("C2_SGQ_MATCH_NO_EXECUTION", lambda: store.observe(ar, docid)["autorizacao_de_execucao"] is False)
    reject, ar = approved("DEMO-A", "doc-reject", doc, decision="rejected")
    check("C2_REJECTED_DENIED", lambda: store.observe(ar, reject), Forbidden)
    check("C2_INVALID_INPUT_DENIED", lambda: reader.read("DEMO-A", "nc", "invalid"), Unavailable)
    lab.check("C2_PG_READ_ONLY_WRITE_DENIED", RUNTIME[0], "BEGIN READ ONLY; SET LOCAL qualityrpa.tenant='DEMO-A'; "
              f"INSERT INTO qrp_quality.records(tenant_id,kind,record_id,operation_id) VALUES ('DEMO-A','nc','{a_only}','DEMO-E-{9:032x}');", error="25006")
    lab.sql(BOOTSTRAP, "UPDATE qrp_private.tenant_registry SET active=false WHERE tenant_id='DEMO-A';")
    check("C2_PG_SUSPENSION_DENIED", lambda: store.observe(ar, aid), Forbidden)
    lab.sql(BOOTSTRAP, "UPDATE qrp_private.tenant_registry SET active=true WHERE tenant_id='DEMO-A';")
    check("C2_AUDIT_CHAIN_VERIFIED", lambda: store.verify_integrity() == store.checkpoint)
    lab.check("C2_PG_A_UNCHANGED", RUNTIME[0], "BEGIN READ ONLY; SET LOCAL qualityrpa.tenant='DEMO-A'; "
              "SELECT count(*) FROM qrp_quality.records; SELECT count(*) FROM qrp_quality.events; COMMIT;", expected=["3", "3"])
    lab.check("C2_PG_B_UNCHANGED", RUNTIME[1], "BEGIN READ ONLY; SET LOCAL qualityrpa.tenant='DEMO-B'; "
              "SELECT count(*) FROM qrp_quality.records; SELECT count(*) FROM qrp_quality.events; COMMIT;", expected=["1", "1"])
    print("IND32C2_BRIDGE_CASES=" + str(count + lab.passed), flush=True)


def main():
    if sys.platform != "linux" or os.geteuid() == 0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp32c2-", dir="/tmp") as tmp:
        lab = Lab(tmp, pg_binaries())
        try:
            lab.start()
            lab.migrate()
            lab.sql(BOOTSTRAP, "SET qualityrpa.ind32b_disposable='yes';\n" + MIGRATION.read_text(encoding="utf-8"))
            run(lab, tmp)
        finally:
            lab.stop()
    print("IND32C2_DISPOSABLE_CLUSTER_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    try:
        main()
    except (OSError, RuntimeError, ValueError, subprocess.TimeoutExpired, Forbidden, Unavailable):
        print("IND32C2 lab failure; confidential details withheld", file=sys.stderr)
        sys.exit(1)
