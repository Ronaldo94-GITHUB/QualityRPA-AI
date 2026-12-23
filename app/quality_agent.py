"""Local advisory agent. External model integration is not enabled."""
from typing import Protocol
from pydantic import BaseModel, Field, ConfigDict
from app.quality_triage import TriageInput, TriageResult, classificar

class AdvisoryProvider(Protocol):
    def suggest(self, priority: str) -> str: ...

class LocalProvider:
    def suggest(self, priority: str) -> str:
        return {
            "critica": "Solicitar avaliacao imediata pelo responsavel de seguranca.",
            "alta": "Investigar causa raiz e propor contencao para revisao.",
            "revisao": "Coletar evidencias e solicitar classificacao humana.",
        }[priority]

class AgentResult(BaseModel):
    model_config = ConfigDict(frozen=True)
    triagem: TriageResult
    sugestao: str = Field(max_length=1000)
    aprovacao_humana: bool = True
    execucao_autonoma: bool = False
    fallback: bool = False

def analisar(dados: TriageInput, provider: AdvisoryProvider | None = None) -> AgentResult:
    triagem = classificar(dados)
    fallback = False
    try:
        suggestion = (provider if provider is not None else LocalProvider()).suggest(triagem.prioridade)
        if not isinstance(suggestion, str) or not suggestion.strip() or len(suggestion) > 1000:
            raise ValueError("Invalid advisory response")
    except Exception:
        suggestion = LocalProvider().suggest(triagem.prioridade)
        fallback = True
    return AgentResult(triagem=triagem, sugestao=suggestion, fallback=fallback)
