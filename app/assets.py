"""IND04: synthetic asset registry, recurring preventive plans, and completion history."""
import json
import sqlite3
from contextlib import closing, contextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.inventory import Code, now
from app.maintenance_planning import (
    DateText, Priority, RequiredMaterial, MaintenancePlan, PreventiveTask, checked_date,
)
from app.maintenance_planning import plan_maintenance

APP_ID = 0x51525042
MAX_ASSETS = 200
MAX_PLANS = 100
ServiceKind = Literal["inspecao", "lubrificacao", "troca_filtro", "troca_componente", "preventiva_geral"]


class AssetConflict(ValueError):
    pass


class AssetMissing(ValueError):
    pass


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    categoria: Literal["maquina", "equipamento_eletrico", "veiculo", "infraestrutura", "outro"]
    setor: Code
    localizacao: Code
    criticidade: Priority


class PreventiveCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    equipamento: Code
    tipo: ServiceKind
    periodicidade_dias: Annotated[int, Field(ge=1, le=365)]
    primeiro_vencimento: DateText
    duracao_minutos: Annotated[int, Field(ge=1, le=1440)]
    materiais: list[RequiredMaterial] = Field(max_length=20)

    @field_validator("primeiro_vencimento")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def unique_materials(self):
        if len({m.codigo for m in self.materiais}) != len(self.materiais):
            raise ValueError("Duplicate material in preventive plan")
        return self


class Completion(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operacao_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    plano: Code
    vencimento_esperado: DateText
    data_conclusao: DateText

    @field_validator("vencimento_esperado", "data_conclusao")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value)


class ScheduleWindow(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    data_referencia: DateText
    horizonte_dias: Annotated[int, Field(ge=1, le=90)]

    @field_validator("data_referencia")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value)


def material_json(materials):
    return json.dumps(sorted((m.model_dump() for m in materials), key=lambda m: m["codigo"]),
                      separators=(",", ":"), sort_keys=True)


def plan_row(row):
    item = dict(row)
    item["materiais"] = json.loads(item["materiais"])
    return item


class AssetStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if app_id == APP_ID and version == 1:
                names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"assets", "preventive_plans", "completions"} <= names:
                    raise sqlite3.DatabaseError("Invalid asset schema")
                return
            if app_id != 0 or version != 0 or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new asset database")
            db.execute("""CREATE TABLE assets(
                codigo TEXT PRIMARY KEY,
                categoria TEXT NOT NULL,
                setor TEXT NOT NULL,
                localizacao TEXT NOT NULL,
                criticidade TEXT NOT NULL CHECK(criticidade IN ('critica','alta','normal')),
                criado_em TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE preventive_plans(
                codigo TEXT PRIMARY KEY,
                equipamento TEXT NOT NULL REFERENCES assets(codigo),
                tipo TEXT NOT NULL,
                periodicidade_dias INTEGER NOT NULL CHECK(periodicidade_dias BETWEEN 1 AND 365),
                primeiro_vencimento TEXT NOT NULL,
                duracao_minutos INTEGER NOT NULL CHECK(duracao_minutos BETWEEN 1 AND 1440),
                materiais TEXT NOT NULL,
                proximo_vencimento TEXT NOT NULL,
                ultima_conclusao TEXT,
                criado_em TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE completions(
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE,
                plano TEXT NOT NULL REFERENCES preventive_plans(codigo),
                vencimento_esperado TEXT NOT NULL,
                data_conclusao TEXT NOT NULL,
                proximo_vencimento TEXT NOT NULL,
                registrado_em TEXT NOT NULL,
                UNIQUE(plano, vencimento_esperado)
            )""")
            db.execute("CREATE INDEX completion_plan ON completions(plano, sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def create_asset(self, data: AssetCreate):
        values = data.model_dump()
        with self.transaction() as db:
            row = db.execute("SELECT * FROM assets WHERE codigo=?", (data.codigo,)).fetchone()
            if row:
                if any(row[k] != v for k, v in values.items()):
                    raise AssetConflict("Asset already registered differently")
                return dict(row)
            if db.execute("SELECT count(*) FROM assets").fetchone()[0] >= MAX_ASSETS:
                raise AssetConflict("Demonstration asset limit")
            db.execute("INSERT INTO assets VALUES(?,?,?,?,?,?)",
                       (data.codigo, data.categoria, data.setor, data.localizacao, data.criticidade, now()))
            return dict(db.execute("SELECT * FROM assets WHERE codigo=?", (data.codigo,)).fetchone())

    def list_assets(self):
        with self.connection() as db:
            return [dict(r) for r in db.execute("SELECT * FROM assets ORDER BY codigo")]

    def create_plan(self, data: PreventiveCreate):
        values = data.model_dump()
        values["materiais"] = material_json(data.materiais)
        with self.transaction() as db:
            if not db.execute("SELECT 1 FROM assets WHERE codigo=?", (data.equipamento,)).fetchone():
                raise AssetMissing("Equipment not registered")
            row = db.execute("SELECT * FROM preventive_plans WHERE codigo=?", (data.codigo,)).fetchone()
            if row:
                if any(row[k] != v for k, v in values.items()):
                    raise AssetConflict("Preventive plan already registered differently")
                return plan_row(row)
            if db.execute("SELECT count(*) FROM preventive_plans").fetchone()[0] >= MAX_PLANS:
                raise AssetConflict("Demonstration plan limit")
            db.execute("""INSERT INTO preventive_plans
                (codigo,equipamento,tipo,periodicidade_dias,primeiro_vencimento,duracao_minutos,
                 materiais,proximo_vencimento,criado_em) VALUES(?,?,?,?,?,?,?,?,?)""",
                (data.codigo, data.equipamento, data.tipo, data.periodicidade_dias,
                 data.primeiro_vencimento, data.duracao_minutos, values["materiais"],
                 data.primeiro_vencimento, now()))
            return plan_row(db.execute("SELECT * FROM preventive_plans WHERE codigo=?", (data.codigo,)).fetchone())

    def list_plans(self):
        with self.connection() as db:
            return [plan_row(r) for r in db.execute("""
                SELECT p.*,a.criticidade FROM preventive_plans p
                JOIN assets a ON p.equipamento=a.codigo ORDER BY p.codigo""")]

    def complete(self, data: Completion):
        with self.transaction() as db:
            existing = db.execute("SELECT * FROM completions WHERE operacao_id=?", (data.operacao_id,)).fetchone()
            if existing:
                if any(existing[k] != v for k,v in data.model_dump().items()):
                    raise AssetConflict("Operation ID reused differently")
                return dict(existing)
            row = db.execute("SELECT * FROM preventive_plans WHERE codigo=?", (data.plano,)).fetchone()
            if row is None:
                raise AssetMissing("Preventive plan not registered")
            if row["proximo_vencimento"] != data.vencimento_esperado:
                raise AssetConflict("Preventive cycle changed")
            if row["ultima_conclusao"] is not None and data.data_conclusao <= row["ultima_conclusao"]:
                raise AssetConflict("Completion must advance the date")
            # Allow an early execution within the current cycle, not arbitrary backdating.
            earliest = date.fromisoformat(row["proximo_vencimento"]) - timedelta(days=row["periodicidade_dias"]-1)
            completed = date.fromisoformat(data.data_conclusao)
            if completed < earliest:
                raise AssetConflict("Completion outside the current cycle")
            next_due = (completed + timedelta(days=row["periodicidade_dias"])).isoformat()
            try:
                checked_date(next_due)
            except ValueError as exc:
                raise AssetConflict("Next due date outside demonstration range") from exc
            db.execute("UPDATE preventive_plans SET ultima_conclusao=?, proximo_vencimento=? WHERE codigo=?",
                       (data.data_conclusao, next_due, data.plano))
            db.execute("""INSERT INTO completions
                (operacao_id,plano,vencimento_esperado,data_conclusao,proximo_vencimento,registrado_em)
                VALUES(?,?,?,?,?,?)""",
                (data.operacao_id, data.plano, data.vencimento_esperado, data.data_conclusao,
                 next_due, now()))
            return dict(db.execute("SELECT * FROM completions WHERE operacao_id=?", (data.operacao_id,)).fetchone())

    def list_completions(self, plano=None, before=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid limit")
        clauses, args = [], []
        if plano is not None:
            clauses.append("plano=?")
            args.append(plano)
        if before is not None:
            clauses.append("sequencia<?")
            args.append(before)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM completions" + where + " ORDER BY sequencia DESC LIMIT ?", (*args,limit+1))]
        return {"conclusoes":rows[:limit],
                "proxima_pagina":rows[limit-1]["sequencia"] if len(rows)>limit else None}

    def schedule(self, window: ScheduleWindow, stock: list[dict]):
        rows = self.list_plans()
        if not rows:
            raise AssetConflict("No preventive plans registered")
        tasks = [PreventiveTask(codigo=r["codigo"], equipamento=r["equipamento"],
                 tipo=r["tipo"], prioridade=r["criticidade"], vencimento=r["proximo_vencimento"],
                 duracao_minutos=r["duracao_minutos"], materiais=r["materiais"]) for r in rows]
        plan = MaintenancePlan(**window.model_dump(), tarefas=tasks)
        result = plan_maintenance(plan, stock)
        result["fonte"] = "planos_preventivos_cadastrados"
        return result
