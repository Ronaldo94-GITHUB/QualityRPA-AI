"""Quality engineering helpers; scores do not authorize risk acceptance."""
from pydantic import BaseModel, ConfigDict, Field

class FMEAInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    severidade: int = Field(ge=1, le=10)
    ocorrencia: int = Field(ge=1, le=10)
    deteccao: int = Field(ge=1, le=10)

def calcular_fmea(data: FMEAInput) -> dict:
    return {"npr": data.severidade * data.ocorrencia * data.deteccao,
            "severidade": data.severidade,
            "revisao_humana": True,
            "risco_aceito": False}

class Plano5W2H(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    o_que: str = Field(min_length=1, max_length=500)
    por_que: str = Field(min_length=1, max_length=500)
    onde: str = Field(min_length=1, max_length=500)
    quando: str = Field(min_length=1, max_length=500)
    quem: str = Field(min_length=1, max_length=500)
    como: str = Field(min_length=1, max_length=1000)
    quanto: str = Field(min_length=1, max_length=500)
