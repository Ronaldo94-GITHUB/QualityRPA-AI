"""Registry of advisory capabilities; no autonomous execution."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from app.document_analysis import analyze_document

class AgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    agente: Literal["documental", "auditoria", "processos", "seguranca", "manutencao", "dados", "rpa"]
    contexto: str = Field(min_length=5, max_length=10000)

def dispatch(data: AgentRequest) -> dict:
    recommendations = {
        "manutencao": "Confira historico de falhas, MTBF, MTTR e plano preventivo.",
        "dados": "Confira origem, periodo, completude e consistencia dos indicadores.",
        "rpa": "Mapeie entradas, excecoes, aprovacao humana e criterio de parada.",
        "auditoria": "Confira evidencias, responsaveis e rastreabilidade.",
        "processos": "Mapeie entradas, etapas, indicadores e pontos de aprovacao.",
        "seguranca": "Revise permissoes, dados sensiveis e registros de acesso.",
        "documental": "Confira os campos candidatos com o documento original.",
    }
    result = {"agente": data.agente, "recomendacao": recommendations[data.agente],
              "metodo": "regras_locais", "revisao_humana": True,
              "execucao_autonoma": False, "conexao_externa": False}
    if data.agente == "documental":
        result["analise"] = analyze_document(data.contexto)
    return result
