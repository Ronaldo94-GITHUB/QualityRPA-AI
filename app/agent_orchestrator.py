from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from app.agent_registry import AgentRequest, dispatch
from app.knowledge_base import KnowledgeQuery
from app.knowledge_pipeline import retrieve_context

class WorkflowRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    fluxo: Literal["industrial", "documental", "automacao"]
    contexto: str = Field(min_length=5, max_length=10000)

WORKFLOWS = {
    "industrial": ("manutencao", "dados", "processos", "seguranca"),
    "documental": ("documental", "auditoria", "seguranca"),
    "automacao": ("rpa", "processos", "auditoria", "seguranca"),
}

def orchestrate(data: WorkflowRequest) -> dict:
    results = [dispatch(AgentRequest(agente=agent, contexto=data.contexto))
               for agent in WORKFLOWS[data.fluxo]]
    evidence = retrieve_context(KnowledgeQuery(consulta=data.contexto[:2000]))
    return {"fluxo": data.fluxo, "resultados": results,
            "conhecimento": evidence, "geracao_llm": False,
            "recomendacoes": [r["recomendacao"] for r in results],
            "metodo": "fluxo_local_predefinido",
            "revisao_humana": True, "execucao_autonoma": False,
            "acao_autorizada": False, "conexao_externa": False}
