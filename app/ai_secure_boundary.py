"""IND28-B: closed-language local AI boundary; no arbitrary prompts or egress."""
import secrets
import unicodedata
from types import MappingProxyType

from app.ai_guardrails import screen
from app import provider_policy as policy
from app.audit_integrity import Checkpoint
from app.identity import Forbidden, Limited, Unavailable, _initialize, _validate_demo
from app.identity_audit_chain import _check_key, _configure_audited, _sign
from app.provider_policy import (
    ProviderPolicyStore, LOCAL, PREFIX, TOPICS, CATALOGUE, _provider_event, _local_topic,
)

SCHEMA = 8
DOMAIN = b"QualityRPA/IND28-B/secure-boundary/v1"
MAX_INPUT = 120
MAX_BYTES = 240
GUARD_EVENTS = frozenset(PREFIX + event for event in (
    "guard_input_rejected", "guard_output_rejected",
))
# Only these explicit normalized phrases are understood. No token matching,
# substring matching, arbitrary field parsing, or fallback to a language model.
ALIASES = MappingProxyType({
    "manutencao": "manutencao", "o que e mtbf": "manutencao",
    "o que e mttr": "manutencao", "indicadores de manutencao": "manutencao",
    "producao": "producao", "o que e oee": "producao",
    "indicadores de producao": "producao",
    "qualidade": "qualidade", "o que e fmea": "qualidade",
    "metodos da qualidade": "qualidade",
    "processos": "processos", "o que e pdca": "processos",
    "melhoria continua": "processos",
    "automacao": "automacao", "o que e rpa": "automacao",
    "automacao de processos": "automacao",
    "erp": "erp", "integracao erp": "erp", "o que e erp": "erp",
    "documentos": "documentos", "o que e ocr": "documentos",
    "analise documental": "documentos",
    "seguranca": "seguranca", "seguranca da informacao": "seguranca",
    "rastreabilidade": "seguranca",
})
# Explicit Latin Portuguese letters; reject controls, non-Latin confusables,
# compatibility forms, markup, URLs, numbers, arbitrary punctuation.
LETTERS = frozenset("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ"
                    "áàâãéêíóôõúüçÁÀÂÃÉÊÍÓÔÕÚÜÇ ")
# Exact ordered evidence manifest for each curated topic. A valid source from
# an unrelated topic, reordered/duplicated evidence or missing expected evidence
# cannot be used to construct a response.
EXPECTED = MappingProxyType({
    "manutencao": ("KB-001",), "producao": ("KB-002",),
    "qualidade": ("KB-003", "KB-002"), "processos": ("KB-004", "KB-005"),
    "automacao": ("KB-005",), "erp": ("KB-006",),
    "documentos": ("KB-007",), "seguranca": ("KB-008",),
})
FLAGS = MappingProxyType({
    "conexao_externa": False, "geracao_llm": False, "revisao_humana": True,
    "execucao_autonoma": False, "acao_autorizada": False,
    "modo": "piloto_local_sintetico",
})


def resolve_text(value):
    """Return a fixed topic or None. Never return original or normalized input."""
    if type(value) is not str or not 1 <= len(value) <= MAX_INPUT:
        return None
    try:
        if len(value.encode("utf-8")) > MAX_BYTES:
            return None
    except UnicodeError:
        return None
    # NFC allows ordinary decomposed accents, but not compatibility folding.
    text = unicodedata.normalize("NFC", value)
    if text.endswith("?"):
        text = text[:-1]
    if not text or any(character not in LETTERS for character in text):
        return None
    text = unicodedata.normalize("NFD", text.lower())
    key = " ".join("".join(c for c in text if not unicodedata.combining(c)).split())
    return ALIASES.get(key)


def _guard_event(tenant, user, event, at):
    if isinstance(event, str) and event in GUARD_EVENTS:
        try:
            _validate_demo(tenant)
            _validate_demo(user)
        except ValueError:
            raise Unavailable() from None
        if type(at) is not int or at < 0:
            raise Unavailable()
        return
    _provider_event(tenant, user, event, at)


def initialize_secure_boundary(path, mfa, ring, active, audit_key):
    """Create disposable schema 8; prior schemas and audit domains remain intact."""
    _check_key(mfa, ring, audit_key)
    ring.get(active)
    instance = secrets.token_hex(16)
    _initialize(path, SCHEMA, lambda db: _configure_audited(db, mfa, active, instance))
    return Checkpoint(instance, 0, _sign(audit_key, b"genesis", [instance], domain=DOMAIN))


def _validate_response(topic, candidate):
    """Verify exact shape and provenance; build a new result from trusted data."""
    if type(candidate) is not dict or set(candidate) != {
            "provedor", "tema", "fontes", "resposta", *FLAGS}:
        raise Unavailable()
    if (type(candidate["provedor"]) is not str or candidate["provedor"] != LOCAL
            or type(candidate["tema"]) is not str or candidate["tema"] != topic):
        raise Unavailable()
    for field, expected in FLAGS.items():
        value = candidate[field]
        if type(value) is not type(expected) or value != expected:
            raise Unavailable()
    ids = EXPECTED[topic]
    supplied = candidate["fontes"]
    if type(supplied) is not list or len(supplied) != len(ids):
        raise Unavailable()
    verified = []
    for item, identifier in zip(supplied, ids):
        if type(item) is not dict or set(item) != {"fonte", "trecho"}:
            raise Unavailable()
        content = CATALOGUE[identifier]
        if (type(item["fonte"]) is not str or item["fonte"] != identifier
                or type(item["trecho"]) is not str or item["trecho"] != content):
            raise Unavailable()
        checked = screen(content)
        if checked["blocked"] or checked["redacted"]:
            raise Unavailable()
        verified.append({"fonte": identifier, "trecho": content})
    answer = "\n".join("[" + item["fonte"] + "] " + item["trecho"] for item in verified)
    if type(candidate["resposta"]) is not str or candidate["resposta"] != answer:
        raise Unavailable()
    return {"provedor": LOCAL, "tema": topic, "fontes": verified,
            "resposta": answer, **FLAGS}


class SecureBoundaryStore(ProviderPolicyStore):
    """All public query entry points in this schema share a closed boundary."""
    schema_version = SCHEMA
    audit_domain = DOMAIN
    _validate_audit_event = staticmethod(_guard_event)

    def query_topic(self, token, provider, topic):
        return self._secure_query(token, provider, topic, text_mode=False)

    def query_text(self, token, provider, text):
        return self._secure_query(token, provider, text, text_mode=True)

    def _secure_query(self, token, provider, value, *, text_mode):
        result = None
        error = Forbidden
        with self._transaction() as db:
            now = self._now()
            self._clock_guard(db, now)
            p = self._principal(db, token, now, "modulos.consultar")
            if (not self._granted(db, p) or not self._enabled(db, p.tenant)
                    or type(provider) is not str or provider != LOCAL):
                event = "provider_denied"
            else:
                topic = (resolve_text(value) if text_mode else
                         value if type(value) is str and len(value) <= MAX_INPUT and value in TOPICS else None)
                if topic is None:
                    event = "guard_input_rejected"
                else:
                    count, own = self._usage(db, p, now)
                    if count >= policy.TENANT_DAILY_LIMIT or own >= policy.USER_DAILY_LIMIT:
                        event = "provider_limit"
                        error = Limited
                    else:
                        try:
                            # Only the enum (never original text) reaches the local gateway.
                            result = _validate_response(topic, _local_topic(topic))
                            event = "provider_completed"
                        except Exception:
                            self._audit(db, now, p.tenant, p.user, PREFIX + "guard_output_rejected")
                            event = "provider_failed"
                            error = Unavailable
            self._audit(db, now, p.tenant, p.user, PREFIX + event)
        if result is None:
            raise error()
        return result
