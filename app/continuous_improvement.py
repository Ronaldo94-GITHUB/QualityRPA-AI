"""Structured investigation records; no automatic causal conclusions."""
from typing import Annotated
from pydantic import BaseModel, ConfigDict, Field, StringConstraints

Note = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=2000)]

class Record(BaseModel):
    model_config = ConfigDict(extra="forbid")

class PDCA(Record):
    planejar: Note
    executar: Note | None = None
    verificar: Note | None = None
    agir: Note | None = None

class EightD(Record):
    d1_equipe: Note
    d2_problema: Note
    d3_contencao: Note | None = None
    d4_causa_raiz: Note | None = None
    d5_correcao: Note | None = None
    d6_validacao: Note | None = None
    d7_prevencao: Note | None = None
    d8_encerramento: Note | None = None

class Ishikawa(Record):
    problema: Note
    maquina: list[Note] = Field(default_factory=list, max_length=30)
    metodo: list[Note] = Field(default_factory=list, max_length=30)
    material: list[Note] = Field(default_factory=list, max_length=30)
    mao_de_obra: list[Note] = Field(default_factory=list, max_length=30)
    medicao: list[Note] = Field(default_factory=list, max_length=30)
    meio_ambiente: list[Note] = Field(default_factory=list, max_length=30)

class FiveWhys(Record):
    problema: Note
    respostas: list[Note] = Field(min_length=1, max_length=20)
    evidencia: Note | None = None

def resumo_investigacao(record: PDCA | EightD | Ishikawa | FiveWhys) -> dict:
    return {"metodo": type(record).__name__, "registro": record.model_dump(),
            "revisao_humana": True, "causa_confirmada": False,
            "acao_autorizada": False}
