from typing import Literal
from pydantic import BaseModel, ConfigDict, Field
from app.agent_registry import AgentRequest, dispatch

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
    return {"fluxo": data.fluxo, "resultados": results,
            "recomendacoes": [r["recomendacao"] for r in results],
            "metodo": "fluxo_local_predefinido",
            "revisao_humana": True, "execucao_autonoma": False,
            "acao_autorizada": False, "conexao_externa": False}
