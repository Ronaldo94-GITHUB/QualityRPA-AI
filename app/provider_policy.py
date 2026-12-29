"""IND28-A: offline, tenant-scoped, fail-closed AI provider policy pilot."""
import secrets
from types import MappingProxyType

from app.ai_gateway import answer_query
from app.ai_guardrails import screen
from app.identity import Forbidden, Limited, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import (
    AuditedVaultStore, _check_key, _configure_audited, _event, _sign,
)
from app.audit_integrity import Checkpoint
from app.knowledge_base import KNOWLEDGE, KnowledgeQuery

SCHEMA = 7
PROVIDER_DOMAIN = b"QualityRPA/IND28-A/provider-policy/v1"
LOCAL = "local_extractive"
MODULE = "inteligencia"
PREFIX = "rbac:inteligencia:"
TENANT_DAILY_LIMIT = 20
USER_DAILY_LIMIT = 5
TOPICS = MappingProxyType({
    "manutencao": "MTBF MTTR manutencao",
    "producao": "OEE producao",
    "qualidade": "FMEA qualidade",
    "processos": "PDCA melhoria processos",
    "automacao": "RPA automacao",
    "erp": "ERP integracao",
    "documentos": "OCR documental",
    "seguranca": "seguranca rastreabilidade",
})
PROVIDER_EVENTS = frozenset(PREFIX + value for value in (
    "provider_enabled", "provider_disabled", "provider_denied",
    "provider_limit", "provider_completed", "provider_failed",
))
CATALOGUE = MappingProxyType({source: content for source, _, content in KNOWLEDGE})


def _provider_event(tenant, user, event, at):
    if isinstance(event, str) and event in PROVIDER_EVENTS:
        try:
            _validate_demo(tenant)
            _validate_demo(user)
        except ValueError:
            raise Unavailable() from None
        if type(at) is not int or at < 0:
            raise Unavailable()
        return
    _event(tenant, user, event, at)


def initialize_provider_policy(path, mfa, ring, active, audit_key):
    """Explicit new offline schema, no migration, secret import or HTTP."""
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_audited(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=PROVIDER_DOMAIN))


class ProviderPolicyStore(AuditedVaultStore):
    """Only the built-in local extractive engine is callable.

    Provider policy and daily usage are derived from the authenticated audit
    chain, not a caller-supplied tenant, environment flag or mutable quota table.
    """

    schema_version = SCHEMA
    _validate_audit_event = staticmethod(_provider_event)
    audit_domain = PROVIDER_DOMAIN

    @staticmethod
    def _granted(db, principal):
        return db.execute(
            "SELECT 1 FROM module_grants WHERE tenant=? AND username=? AND module=?",
            (principal.tenant, principal.user, MODULE),
        ).fetchone() is not None

    @staticmethod
    def _clock_guard(db, now):
        # Refuse quota operations after observed wall-clock rollback. This
        # does not certify UTC or protect against an untrusted system clock.
        latest = db.execute("SELECT max(at) FROM identity_audit").fetchone()[0]
        if type(now) is not int or now < 0 or (latest is not None and now < latest):
            raise Unavailable()

    @staticmethod
    def _enabled(db, tenant):
        row = db.execute("""SELECT event FROM identity_audit WHERE tenant=?
            AND event IN (?,?,?,?,?) ORDER BY id DESC LIMIT 1""",
            (tenant, PREFIX + "provider_enabled", PREFIX + "provider_disabled",
             "tenant_suspended_sessions_revoked", "tenant_retired_sessions_revoked",
             "tenant_active_sessions_revoked")).fetchone()
        return row is not None and row[0] == PREFIX + "provider_enabled"

    @staticmethod
    def _usage(db, principal, now):
        day = (now // 86400) * 86400
        count, own = db.execute("""SELECT count(*),
            coalesce(sum(CASE WHEN username=? THEN 1 ELSE 0 END),0)
            FROM identity_audit WHERE tenant=? AND at>=? AND at<?
            AND event IN (?,?)""",
            (principal.user, principal.tenant, day, day + 86400,
             PREFIX + "provider_completed", PREFIX + "provider_failed")).fetchone()
        return count, own

    def _status(self, db, principal, now):
        count, own = self._usage(db, principal, now)
        return {"provedor": LOCAL, "habilitado": self._enabled(db, principal.tenant),
                "externos_habilitados": False, "quota_empresa_diaria": TENANT_DAILY_LIMIT,
                "quota_usuario_diaria": USER_DAILY_LIMIT,
                "saldo_empresa": max(0, TENANT_DAILY_LIMIT - count),
                "saldo_usuario": max(0, USER_DAILY_LIMIT - own),
                "modo": "piloto_local_sintetico"}

    def configure_provider(self, token, enabled):
        """Only authenticated tenant administrators with explicit module grant."""
        result = None
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            if p.role == "administrador" and self._granted(db, p) and type(enabled) is bool:
                event = "provider_enabled" if enabled else "provider_disabled"
                self._audit(db, now, p.tenant, p.user, PREFIX + event)
                result = self._status(db, p, now)
            else:
                self._audit(db, now, p.tenant, p.user, PREFIX + "provider_denied")
        if result is None:
            raise Forbidden()
        return result

    def provider_policy(self, token):
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            if self._granted(db, p):
                return self._status(db, p, now)
            self._audit(db, now, p.tenant, p.user, PREFIX + "provider_denied")
        raise Forbidden()

    def query_topic(self, token, provider, topic):
        """No raw prompt, URL, arbitrary model, SDK, callback or external request."""
        result = None
        error = Forbidden
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            if (not self._granted(db, p) or not self._enabled(db, p.tenant)
                    or type(provider) is not str or provider != LOCAL
                    or type(topic) is not str or topic not in TOPICS):
                event = "provider_denied"
            else:
                count, own = self._usage(db, p, now)
                if count >= TENANT_DAILY_LIMIT or own >= USER_DAILY_LIMIT:
                    event = "provider_limit"
                    error = Limited
                else:
                    try:
                        result = _local_topic(topic)
                        event = "provider_completed"
                    except Exception:
                        # Fixed error, no exception message, query or output logged.
                        event = "provider_failed"
                        error = Unavailable
            self._audit(db, now, p.tenant, p.user, PREFIX + event)
        if result is None:
            raise error()
        return result


def _local_topic(topic):
    evidence = answer_query(KnowledgeQuery(consulta=TOPICS[topic], limite=3), provider=None)
    if (evidence["saida_bloqueada"] or evidence["saida_mascarada"]
            or evidence["fallback"] or evidence["metodo"] != "extrativo_local"):
        raise Unavailable()
    sources = evidence["fontes"]
    if not isinstance(sources, list) or not 1 <= len(sources) <= 3:
        raise Unavailable()
    verified = []
    for source in sources:
        identifier, content = source["fonte"], source["trecho"]
        if identifier not in CATALOGUE or content != CATALOGUE[identifier]:
            raise Unavailable()
        checked = screen(content)
        if checked["blocked"] or checked["redacted"]:
            raise Unavailable()
        verified.append({"fonte": identifier, "trecho": content})
    # Construct response ONLY from the curated exact-match excerpts. Discard
    # arbitrary gateway prose, extra keys, and any unverified metadata.
    return {"provedor": LOCAL, "tema": topic, "fontes": verified,
            "resposta": "\n".join("[" + item["fonte"] + "] " + item["trecho"] for item in verified),
            "conexao_externa": False, "geracao_llm": False,
            "revisao_humana": True, "execucao_autonoma": False,
            "acao_autorizada": False, "modo": "piloto_local_sintetico"}
