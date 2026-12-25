"""Offline extractive gateway. No external provider is configured."""
from typing import Protocol
from app.ai_guardrails import screen
from app.knowledge_base import KnowledgeQuery
from app.knowledge_pipeline import retrieve_context

class AdvisoryProvider(Protocol):
    def answer(self, sources: tuple[tuple[str, str], ...]) -> str: ...

def local_answer(sources):
    return "\n".join(f"[{source}] {content}" for source, content in sources)

def answer_query(data: KnowledgeQuery, provider: AdvisoryProvider | None = None):
    evidence = retrieve_context(data)
    sources = tuple((item["fonte"], item["trecho"]) for item in evidence["fontes"])
    response = "Nenhuma evidencia encontrada. Consulte um especialista."
    fallback = False
    output_blocked = False
    output_redacted = False
    method = "sem_evidencia"
    if sources:
        response = local_answer(sources)
        method = "extrativo_local"
        if provider is not None:
            try:
                candidate = provider.answer(sources)
                if not isinstance(candidate, str) or not candidate.strip() or len(candidate) > 4000:
                    raise ValueError("Invalid provider response")
                checked = screen(candidate.strip())
                if checked["blocked"]:
                    output_blocked = True
                    raise ValueError("Provider output blocked")
                response = checked["text"]
                output_redacted = checked["redacted"]
                method = "provedor_injetado_nao_verificado"
            except Exception:
                fallback = True
    checked = screen(response)
    if checked["blocked"]:
        response = "Resposta indisponivel. Consulte um especialista."
        output_blocked = True
        method = "saida_bloqueada"
    else:
        response = checked["text"]
        output_redacted = output_redacted or checked["redacted"]
    return {"resposta": response, "saida_bloqueada": output_blocked,
            "saida_mascarada": output_redacted, "fontes": evidence["fontes"],
            "metodo": method, "fallback": fallback,
            "revisao_humana": True, "verificado": False,
            "execucao_autonoma": False, "acao_autorizada": False}
