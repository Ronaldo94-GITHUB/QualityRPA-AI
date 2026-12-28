"""IND03: synthetic preventive-maintenance planning, no stock writes."""
from datetime import date, timedelta
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from app.inventory import Code, MAX_QUANTITY

DateText = Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}$", min_length=10, max_length=10)]
Priority = Literal["critica", "alta", "normal"]
MaterialQuantity = Annotated[int, Field(ge=1, le=MAX_QUANTITY)]
PRIORITY_ORDER = {"critica": 0, "alta": 1, "normal": 2}


def checked_date(value):
    parsed = date.fromisoformat(value)
    if not date(2000, 1, 1) <= parsed <= date(2100, 12, 31):
        raise ValueError("Date outside demonstration range")
    return value


class RequiredMaterial(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    quantidade: MaterialQuantity


class PreventiveTask(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    equipamento: Code
    tipo: Literal["inspecao", "lubrificacao", "troca_filtro", "troca_componente", "preventiva_geral"]
    prioridade: Priority
    vencimento: DateText
    duracao_minutos: Annotated[int, Field(ge=1, le=1440)]
    materiais: list[RequiredMaterial] = Field(max_length=20)

    @field_validator("vencimento")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def unique_materials(self):
        if len({mat.codigo for mat in self.materiais}) != len(self.materiais):
            raise ValueError("Duplicate material in task")
        return self


class MaintenancePlan(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    data_referencia: DateText
    horizonte_dias: Annotated[int, Field(ge=1, le=90)]
    tarefas: list[PreventiveTask] = Field(min_length=1, max_length=100)

    @field_validator("data_referencia")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def unique_tasks(self):
        if len({task.codigo for task in self.tarefas}) != len(self.tarefas):
            raise ValueError("Duplicate task")
        return self


def plan_maintenance(plan: MaintenancePlan, stock: list[dict]) -> dict:
    reference = date.fromisoformat(plan.data_referencia)
    end = reference + timedelta(days=plan.horizonte_dias - 1)
    initial = {row["codigo"]: row["disponivel"] for row in stock}
    units = {row["codigo"]: row["unidade"] for row in stock}
    remaining = dict(initial)
    ordered = sorted(plan.tarefas, key=lambda t: (PRIORITY_ORDER[t.prioridade], t.vencimento, t.codigo))
    results, demand = [], {}
    for task in ordered:
        due = date.fromisoformat(task.vencimento)
        period = "atrasada" if due < reference else "no_horizonte" if due <= end else "fora_horizonte"
        if period == "fora_horizonte":
            details, suitable = [], False
            situation = "fora_horizonte"
        else:
            details = []
            for mat in task.materiais:
                available = remaining.get(mat.codigo, 0)
                demand[mat.codigo] = demand.get(mat.codigo, 0) + mat.quantidade
                details.append({
                    "codigo": mat.codigo,
                    "unidade": units.get(mat.codigo),
                    "quantidade": mat.quantidade,
                    "disponivel_simulado_antes": available,
                    "falta": max(0, mat.quantidade - available),
                    "cadastrado": mat.codigo in initial,
                })
            suitable = all(detail["falta"] == 0 for detail in details)
            if suitable:
                for mat in task.materiais:
                    remaining[mat.codigo] -= mat.quantidade
            situation = "materiais_disponiveis" if suitable else "pendencia_material"
        results.append({
            "codigo": task.codigo, "equipamento": task.equipamento, "tipo": task.tipo,
            "prioridade": task.prioridade, "vencimento": task.vencimento,
            "duracao_minutos": task.duracao_minutos, "periodo": period,
            "situacao": situation, "materiais": details,
            "alocacao_simulada": suitable and bool(task.materiais),
        })
    in_scope = [result for result in results if result["periodo"] != "fora_horizonte"]
    requirements = [
        {"codigo": code, "unidade": units.get(code), "demanda_total": quantity,
         "disponivel_inicial": initial.get(code, 0),
         "falta_total": max(0, quantity - initial.get(code, 0)),
         "saldo_simulado": remaining.get(code, 0), "cadastrado": code in initial}
        for code, quantity in sorted(demand.items())
    ]
    return {
        "data_referencia": plan.data_referencia, "fim_horizonte_inclusivo": end.isoformat(),
        "total_tarefas": len(results), "tarefas_no_escopo": len(in_scope),
        "tarefas_atrasadas": sum(r["periodo"] == "atrasada" for r in results),
        "tarefas_com_materiais": sum(r["situacao"] == "materiais_disponiveis" for r in in_scope),
        "tarefas_com_pendencia": sum(r["situacao"] == "pendencia_material" for r in in_scope),
        "minutos_planejados": sum(r["duracao_minutos"] for r in in_scope),
        "tarefas": results,
        "necessidades": requirements,
        "modo": "simulacao_local",
        "revisao_humana": True,
        "acao_autorizada": False,
        "gravacao_externa": False,
        "reservas_reais_criadas": False,
    }
