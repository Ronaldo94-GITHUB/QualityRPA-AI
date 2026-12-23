"""Advisory triage only; never authorizes operational actions."""
import re
import unicodedata
from typing import Literal
from pydantic import BaseModel, ConfigDict, Field

class TriageInput(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True, extra="forbid")
    setor: str = Field(min_length=2, max_length=100)
    tipo_ocorrencia: str = Field(min_length=2, max_length=100)
    descricao: str = Field(min_length=5, max_length=2000)

class TriageResult(BaseModel):
    prioridade: Literal["critica", "alta", "revisao"]
    recomendacao: str
    aprovacao_humana: bool = True
    metodo: Literal["regras_v1"] = "regras_v1"

def classificar(dados: TriageInput) -> TriageResult:
    raw = f"{dados.tipo_ocorrencia} {dados.descricao}".casefold()
    normalized = "".join(c for c in unicodedata.normalize("NFKD", raw)
                         if not unicodedata.combining(c))
    if re.search(r"\b(acidente|incendio|contaminacao|lesao|risco de morte)\b", normalized):
        return TriageResult(prioridade="critica", recomendacao="Encaminhar imediatamente ao responsavel de seguranca e qualidade.")
    if re.search(r"\b(parada|defeito|fora da especificacao|nao conformidade)\b", normalized):
        return TriageResult(prioridade="alta", recomendacao="Solicitar avaliacao de impacto e plano de contencao.")
    return TriageResult(prioridade="revisao", recomendacao="Solicitar classificacao manual; ausencia de palavras-chave nao indica baixo risco.")
