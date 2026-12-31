"""IND32-C1: authenticated synthetic review intents, no operational dispatch.

The signed audit chain is the source of intent state. No PostgreSQL write,
real record lookup, execution capability, API route or real-data input.
"""
import re
import secrets
from types import MappingProxyType

from app.audit_integrity import Checkpoint
from app.identity import AUDIT_TTL, Denied, Forbidden, Limited, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _sign
from app.identity_mfa import TOTP_RE
from app.privacy_controls import PrivacyStore, _configure_privacy, _privacy_event
from app.quality_pilot_contract import lookup, catalog, role_candidates
from app.rbac_policy import allowed_actions

SCHEMA = 11
DOMAIN = b"QualityRPA/IND32-C1/quality-review/v1"
PREFIX = "q32:"
TTL = 600
FAIL_WINDOW = 300
MAX_FAILURES = 5
RECORD = re.compile(r"DEMO-R-[a-f0-9]{32}")
INTENT = re.compile(r"[a-f0-9]{32}")
NUMBER = re.compile(r"[1-9][0-9]{0,8}")
REVIEW_OPS = MappingProxyType({
    "nc-plan": ("/api/v3/nc/transicoes", "aprovar_plano"),
    "nc-verify": ("/api/v3/nc/transicoes", "verificar"),
    "nc-cancel": ("/api/v3/nc/transicoes", "cancelar"),
    "doc-approve": ("/api/v3/sgq/documentos/decisoes", "aprovar"),
    "doc-reject": ("/api/v3/sgq/documentos/decisoes", "rejeitar"),
    "doc-obsolete": ("/api/v3/sgq/documentos/decisoes", "tornar_obsoleta"),
    "audit-approve": ("/api/v3/sgq/auditorias/decisoes", "aprovar_relatorio"),
    "audit-reject": ("/api/v3/sgq/auditorias/decisoes", "rejeitar_relatorio"),
    "audit-cancel": ("/api/v3/sgq/auditorias/decisoes", "cancelar"),
})
STATIC = frozenset(("q32:probe_match", "q32:probe_denied", "q32:request_denied",
                    "q32:review_denied", "q32:factor_denied", "q32:factor_limited"))


def _operation(code):
    if type(code) is not str or code not in REVIEW_OPS:
        raise Forbidden()
    path, command = REVIEW_OPS[code]
    op = lookup("POST", path, command)
    if op.action != "revisar":
        raise Unavailable()
    return op


def _quality_event(tenant, user, event, at):
    if not isinstance(event, str) or not event.startswith(PREFIX):
        return _privacy_event(tenant, user, event, at)
    try:
        _validate_demo(tenant)
        _validate_demo(user)
    except ValueError:
        raise Unavailable() from None
    if type(at) is not int or at < 0 or len(event) > 150:
        raise Unavailable()
    if event in STATIC:
        return
    f = event.split(":")
    if (len(f) == 7 and f[1] == "request" and f[2] in REVIEW_OPS
            and INTENT.fullmatch(f[3]) and RECORD.fullmatch(f[4])
            and NUMBER.fullmatch(f[5]) and NUMBER.fullmatch(f[6])):
        return
    if len(f) == 4 and f[1] == "review" and INTENT.fullmatch(f[2]) and f[3] in ("accepted", "rejected"):
        return
    raise Unavailable()


def initialize_quality_review(path, mfa, ring, active, audit_key):
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_privacy(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


class QualityReviewStore(PrivacyStore):
    schema_version = SCHEMA
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_quality_event)

    @staticmethod
    def _module_granted(db, tenant, user, module):
        return db.execute("SELECT 1 FROM module_grants WHERE tenant=? AND username=? AND module=?",
                          (tenant, user, module)).fetchone() is not None

    @staticmethod
    def _intents(db):
        # All state reconstructed from authenticated, bounded, ordered events.
        intents = {}
        subjects = set()
        for row in db.execute("SELECT at,tenant,username,event FROM identity_audit WHERE event LIKE 'q32:%' ORDER BY id"):
            at, tenant, user, event = tuple(row)
            if event in STATIC:
                continue
            f = event.split(":")
            if f[1] == "request":
                code, identifier, record, version, generation = f[2:]
                key = (tenant, identifier)
                subject = (tenant, code, record, version)
                if key in intents or subject in subjects:
                    raise Unavailable()
                subjects.add(subject)
                intents[key] = dict(code=code, record=record, version=version, generation=int(generation),
                                    requester=user, created=at, state="pending")
            else:
                key = (tenant, f[2])
                item = intents.get(key)
                if (item is None or item["state"] != "pending" or item["requester"] == user
                        or not item["created"] <= at < item["created"] + TTL):
                    raise Unavailable()
                item.update(state=f[3], reviewer=user)
        return intents

    def _verify(self, db, instance):
        result = super()._verify(db, instance)
        self._intents(db)
        return result

    @staticmethod
    def _response(identifier, state):
        return {"intencao_demo": identifier, "estado": state, "dados_sinteticos": True,
                "execucao_operacional": False, "autorizacao_de_execucao": False,
                "postgresql_alterado": False, "producao_autorizada": False}

    def review_audit(self, token, module):
        """Minimized q32 review events: explicit tenant, module and audit role.
        Does not expose record IDs, generation, unscoped denials, or capabilities.
        """
        if type(module) is not str or module not in ("nao-conformidades", "auditorias-qualidade"):
            raise Forbidden()
        result = None
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            if ("auditar" in allowed_actions(p.role, module)
                    and self._module_granted(db, p.tenant, p.user, module)):
                result = []
                intents = self._intents(db)
                rows = db.execute(
                    "SELECT at,username,event FROM identity_audit WHERE tenant=? AND at>=? "
                    "AND (event LIKE 'q32:request:%' OR event LIKE 'q32:review:%') ORDER BY id DESC",
                    (p.tenant, now-AUDIT_TTL))
                for row in rows:
                    fields = row["event"].split(":")
                    request = fields[1] == "request"
                    identifier = fields[3] if request else fields[2]
                    item = intents.get((p.tenant, identifier))
                    if item is None:
                        raise Unavailable()
                    if _operation(item["code"]).module != module:
                        continue
                    result.append({"momento_unix": row["at"], "usuario_demo": row["username"],
                                   "intencao_demo": identifier,
                                   "evento": "solicitacao" if request else "decisao",
                                   "estado": "pending" if request else fields[3]})
                    if len(result) == 100:
                        break
            self._audit(db, now, p.tenant, p.user,
                        "rbac:" + module + ":auditar:" + ("permitido" if result is not None else "negado"))
        if result is None:
            raise Forbidden()
        return {"eventos": result, "dados_sinteticos": True,
                "execucao_operacional": False, "autorizacao_de_execucao": False,
                "producao_autorizada": False}

    def check_contract(self, token, method, path, command=None):
        """Check identity and role compatibility; returns no capability."""
        result = False
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            try:
                op = lookup(method, path, command)
            except ValueError:
                op = None
            if op is not None:
                result = (p.role in role_candidates(op) and self._module_granted(db, p.tenant, p.user, op.module))
            self._audit(db, now, p.tenant, p.user, "q32:probe_match" if result else "q32:probe_denied")
        if not result:
            raise Forbidden()
        return {"compatibilidade": True, "mfa": True, "autorizacao_de_execucao": False}

    def request_review(self, token, code, record, version):
        if type(record) is not str or not RECORD.fullmatch(record) or type(version) is not int or not 1 <= version <= 999999999:
            raise Forbidden()
        op = _operation(code)
        identifier = None
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            intents = self._intents(db)
            duplicate = any(t == p.tenant and (v["code"], v["record"], v["version"]) == (code, record, str(version))
                            for (t, _), v in intents.items())
            if (not duplicate and self._module_granted(db, p.tenant, p.user, op.module)
                    and "enviar" in allowed_actions(p.role, op.module)):
                generation = db.execute("SELECT generation FROM identities WHERE tenant=? AND username=?",
                                        (p.tenant, p.user)).fetchone()[0]
                if not NUMBER.fullmatch(str(generation)):
                    raise Unavailable()
                identifier = secrets.token_hex(16)
                if (p.tenant, identifier) in intents:
                    raise Unavailable()
                self._audit(db, now, p.tenant, p.user,
                            f"q32:request:{code}:{identifier}:{record}:{version}:{generation}")
            else:
                self._audit(db, now, p.tenant, p.user, "q32:request_denied")
        if identifier is None:
            raise Forbidden()
        return self._response(identifier, "pending")

    def decide_review(self, token, identifier, decision, confirm, code):
        """Fresh single-use TOTP + explicit decision; never executes a record."""
        if (type(identifier) is not str or not INTENT.fullmatch(identifier)
                or type(decision) is not str or decision not in ("accepted", "rejected") or confirm is not True):
            raise Forbidden()
        error = Forbidden
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            item = self._intents(db).get((p.tenant, identifier))
            valid = False
            if item is not None and item["state"] == "pending" and p.user != item["requester"] and item["created"] <= now < item["created"] + TTL:
                op = _operation(item["code"])
                requester = db.execute("SELECT active,role,generation FROM identities WHERE tenant=? AND username=?",
                                       (p.tenant, item["requester"])).fetchone()
                valid = (requester is not None and requester["active"] == 1 and requester["generation"] == item["generation"]
                         and "enviar" in allowed_actions(requester["role"], op.module)
                         and self._module_granted(db, p.tenant, item["requester"], op.module)
                         and p.role in role_candidates(op) and self._module_granted(db, p.tenant, p.user, op.module))
            event = "q32:review_denied"
            if valid:
                failures = db.execute("SELECT count(*) FROM identity_audit WHERE tenant=? AND username=? AND at>=? AND event='q32:factor_denied'",
                                      (p.tenant, p.user, now-FAIL_WINDOW)).fetchone()[0]
                if failures >= MAX_FAILURES:
                    event, error = "q32:factor_limited", Limited
                else:
                    row = db.execute("SELECT * FROM identities WHERE tenant=? AND username=?", (p.tenant, p.user)).fetchone()
                    if type(code) is str and TOTP_RE.fullmatch(code) and self._consume_login_factor(db, row, code, now):
                        event, error = f"q32:review:{identifier}:{decision}", None
                    else:
                        event, error = "q32:factor_denied", Denied
            self._audit(db, now, p.tenant, p.user, event)
        if error is not None:
            raise error()
        return self._response(identifier, decision)


def review_contract_complete():
    return {(o.path, o.command) for o in catalog() if o.action == "revisar"} == set(REVIEW_OPS.values())
