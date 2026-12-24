"""Offline extractive gateway. No external provider is configured."""
from typing import Protocol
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
    method = "sem_evidencia"
    if sources:
        response = local_answer(sources)
        method = "extrativo_local"
        if provider is not None:
            try:
                candidate = provider.answer(sources)
                if not isinstance(candidate, str) or not candidate.strip() or len(candidate) > 4000:
                    raise ValueError("Invalid provider response")
                response = candidate.strip()
                method = "provedor_injetado_nao_verificado"
            except Exception:
                fallback = True
    return {"resposta": response, "fontes": evidence["fontes"],
            "metodo": method, "fallback": fallback,
            "revisao_humana": True, "verificado": False,
            "execucao_autonoma": False, "acao_autorizada": False}
