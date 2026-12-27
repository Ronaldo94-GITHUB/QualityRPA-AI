"""Deterministic planning of synthetic material quantities; no stock writes."""
from typing import Annotated
from pydantic import BaseModel, ConfigDict, Field, model_validator

Quantity = Annotated[int, Field(ge=0, le=1_000_000)]


class MaterialInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: str = Field(pattern=r"^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$", max_length=29)
    estoque_fisico: Quantity
    reservado: Quantity
    recebimentos_previstos: Quantity
    demanda_planejada: Quantity
    estoque_minimo: Quantity

    @model_validator(mode="after")
    def validate_reservation(self):
        if self.reservado > self.estoque_fisico:
            raise ValueError("Reservation exceeds physical stock")
        return self


class MaterialPlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    materiais: list[MaterialInput] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def unique_codes(self):
        if len({item.codigo for item in self.materiais}) != len(self.materiais):
            raise ValueError("Repeated material code")
        return self


def plan_materials(plan: MaterialPlan) -> dict:
    results = []
    for item in plan.materiais:
        available = item.estoque_fisico - item.reservado
        projected = available + item.recebimentos_previstos - item.demanda_planejada
        deficit_now = max(0, item.demanda_planejada - available)
        replenishment = max(0, item.estoque_minimo - projected)
        status = ("deficit_projetado" if projected < 0
                  else "abaixo_do_minimo" if projected < item.estoque_minimo
                  else "adequado")
        results.append({
            "codigo": item.codigo,
            "disponivel_atual": available,
            "saldo_projetado": projected,
            "falta_sem_recebimentos": deficit_now,
            "reposicao_sugerida": replenishment,
            "situacao": status,
        })
    return {
        "materiais": results,
        "total_materiais": len(results),
        "materiais_com_falta_imediata": sum(r["falta_sem_recebimentos"] > 0 for r in results),
        "materiais_com_deficit_projetado": sum(r["saldo_projetado"] < 0 for r in results),
        "materiais_com_reposicao_sugerida": sum(r["reposicao_sugerida"] > 0 for r in results),
        "modo": "simulacao_local",
        "revisao_humana": True,
        "acao_autorizada": False,
        "gravacao_externa": False,
    }
