"""Offline ERP integration previews; no external calls or writes."""
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class ERPPreview(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    sistema: Literal["sap", "totvs", "infor_m3"]
    operacao: Literal["material", "ordem_manutencao", "nao_conformidade"]
    referencia: str = Field(min_length=1, max_length=100)

def preview(data: ERPPreview) -> dict:
    return {"sistema": data.sistema, "operacao": data.operacao,
            "referencia": data.referencia, "modo": "simulacao_local",
            "conexao_externa": False, "gravacao_externa": False,
            "revisao_humana": True, "acao_autorizada": False}
