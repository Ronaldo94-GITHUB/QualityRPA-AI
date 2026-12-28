"""IND05: demonstrative work orders with explicit, auditable state transitions."""
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.inventory import Code, now
from app.maintenance_planning import DateText, Priority, RequiredMaterial, checked_date, PRIORITY_ORDER

APP_ID = 0x51525043
MAX_ORDERS = 300
OrderStatus = Literal["aberta", "aprovada", "em_atendimento", "concluida", "rejeitada", "cancelada"]
OrderAction = Literal["aprovar", "rejeitar", "iniciar", "concluir", "cancelar"]
FailureKind = Literal["mecanica", "eletrica", "hidraulica", "pneumatica", "outra"]
OPERATIONS = {
    ("aberta", "aprovar"): "aprovada",
    ("aberta", "rejeitar"): "rejeitada",
    ("aberta", "cancelar"): "cancelada",
    ("aprovada", "iniciar"): "em_atendimento",
    ("aprovada", "cancelar"): "cancelada",
    ("em_atendimento", "concluir"): "concluida",
    ("em_atendimento", "cancelar"): "cancelada",
}
ACTIVE = {"aberta", "aprovada", "em_atendimento"}


class OrderConflict(ValueError):
    pass


class OrderMissing(ValueError):
    pass


class WorkOrderCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    equipamento: Code
    tipo: Literal["preventiva", "corretiva"]
    plano: Code | None = None
    ciclo: DateText | None = None
    prazo: DateText | None = None
    prioridade: Priority | None = None
    duracao_minutos: Annotated[int, Field(ge=1, le=1440)] | None = None
    falha: FailureKind | None = None
    materiais: list[RequiredMaterial] | None = Field(default=None, max_length=20)

    @field_validator("ciclo", "prazo")
    @classmethod
    def valid_date(cls, value):
        return checked_date(value) if value is not None else None

    @model_validator(mode="after")
    def verify_type(self):
        manual = (self.prazo, self.prioridade, self.duracao_minutos, self.falha, self.materiais)
        if self.tipo == "preventiva":
            if self.plano is None or self.ciclo is None or any(x is not None for x in manual):
                raise ValueError("Preventive order must use the registered plan and cycle")
        elif self.plano is not None or self.ciclo is not None or any(x is None for x in manual):
            raise ValueError("Corrective order requires explicit scope")
        if self.materiais is not None and len({m.codigo for m in self.materiais}) != len(self.materiais):
            raise ValueError("Duplicate material")
        return self


class OrderTransition(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operacao_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    codigo: Code
    estado_esperado: OrderStatus
    acao: OrderAction
    responsavel_demo: Code
    confirma_simulacao: bool

    @field_validator("confirma_simulacao")
    @classmethod
    def confirm(cls, value):
        if not value:
            raise ValueError("Explicit simulation confirmation required")
        return value


def canonical_request(data: WorkOrderCreate):
    values = data.model_dump()
    if values["materiais"] is not None:
        values["materiais"].sort(key=lambda x: x["codigo"])
    return json.dumps(values, sort_keys=True, separators=(",", ":"))


def order_row(row):
    item = dict(row)
    item.pop("request", None)
    item["materiais"] = json.loads(item["materiais"])
    return item


class WorkOrderStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if app_id == APP_ID and version == 1:
                names = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"orders", "order_events"} <= names:
                    raise sqlite3.DatabaseError("Invalid order schema")
                return
            if app_id != 0 or version != 0 or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new work order database")
            db.execute("""CREATE TABLE orders(
                codigo TEXT PRIMARY KEY, request TEXT NOT NULL,
                equipamento TEXT NOT NULL, tipo TEXT NOT NULL CHECK(tipo IN ('preventiva','corretiva')),
                plano TEXT, ciclo TEXT, prazo TEXT NOT NULL, prioridade TEXT NOT NULL,
                duracao_minutos INTEGER NOT NULL CHECK(duracao_minutos BETWEEN 1 AND 1440),
                falha TEXT, materiais TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('aberta','aprovada','em_atendimento','concluida','rejeitada','cancelada')),
                criado_em TEXT NOT NULL, atualizado_em TEXT NOT NULL,
                CHECK((tipo='preventiva' AND plano IS NOT NULL AND ciclo IS NOT NULL AND falha IS NULL)
                    OR (tipo='corretiva' AND plano IS NULL AND ciclo IS NULL AND falha IS NOT NULL)),
                UNIQUE(plano,ciclo)
            )""")
            db.execute("""CREATE TABLE order_events(
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE, codigo TEXT NOT NULL REFERENCES orders(codigo),
                estado_esperado TEXT NOT NULL, acao TEXT NOT NULL, responsavel_demo TEXT NOT NULL,
                estado_novo TEXT NOT NULL, registrado_em TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX order_history ON order_events(codigo,sequencia)")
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

    def create(self, data: WorkOrderCreate, assets):
        request = canonical_request(data)
        with self.transaction() as db:
            existing = db.execute("SELECT * FROM orders WHERE codigo=?", (data.codigo,)).fetchone()
            if existing:
                if existing["request"] != request:
                    raise OrderConflict("Order code reused with different request")
                return order_row(existing)
            if db.execute("SELECT count(*) FROM orders").fetchone()[0] >= MAX_ORDERS:
                raise OrderConflict("Demonstration order limit")
            equipment = next((a for a in assets.list_assets() if a["codigo"] == data.equipamento), None)
            if equipment is None:
                raise OrderMissing("Equipment not registered")
            if data.tipo == "preventiva":
                plan = next((p for p in assets.list_plans() if p["codigo"] == data.plano), None)
                if plan is None:
                    raise OrderMissing("Preventive plan not registered")
                if plan["equipamento"] != data.equipamento or plan["proximo_vencimento"] != data.ciclo:
                    raise OrderConflict("Preventive cycle or equipment changed")
                if db.execute("SELECT 1 FROM orders WHERE plano=? AND ciclo=?", (data.plano, data.ciclo)).fetchone():
                    raise OrderConflict("Order already exists for this cycle")
                due, priority, duration, materials = (plan["proximo_vencimento"], plan["criticidade"],
                                                       plan["duracao_minutos"], plan["materiais"])
            else:
                due, priority, duration = data.prazo, data.prioridade, data.duracao_minutos
                # Never lower the declared equipment criticality.
                if PRIORITY_ORDER[priority] > PRIORITY_ORDER[equipment["criticidade"]]:
                    raise OrderConflict("Corrective priority below asset criticality")
                materials = [m.model_dump() for m in data.materiais]
            stamp = now()
            db.execute("""INSERT INTO orders VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)""",
                (data.codigo, request, data.equipamento, data.tipo, data.plano, data.ciclo, due, priority,
                 duration, data.falha, json.dumps(sorted(materials,key=lambda m:m["codigo"]),
                 separators=(",",":")), "aberta", stamp, stamp))
            return order_row(db.execute("SELECT * FROM orders WHERE codigo=?", (data.codigo,)).fetchone())

    def list_orders(self, status=None, equipamento=None):
        clauses, args = [], []
        for field,value in (("status",status),("equipamento",equipamento)):
            if value is not None:
                clauses.append(field+"=?")
                args.append(value)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            return [order_row(r) for r in db.execute("SELECT * FROM orders"+where+" ORDER BY codigo",args)]

    def transition(self, data: OrderTransition):
        with self.transaction() as db:
            existing = db.execute("SELECT * FROM order_events WHERE operacao_id=?", (data.operacao_id,)).fetchone()
            if existing:
                if any(existing[k] != v for k,v in data.model_dump(exclude={"confirma_simulacao"}).items()):
                    raise OrderConflict("Operation ID reused differently")
                return dict(existing)
            order = db.execute("SELECT * FROM orders WHERE codigo=?", (data.codigo,)).fetchone()
            if order is None:
                raise OrderMissing("Order not registered")
            target = OPERATIONS.get((data.estado_esperado,data.acao))
            if order["status"] != data.estado_esperado or target is None:
                raise OrderConflict("State changed or transition not allowed")
            stamp = now()
            db.execute("UPDATE orders SET status=?,atualizado_em=? WHERE codigo=?", (target,stamp,data.codigo))
            db.execute("""INSERT INTO order_events
                (operacao_id,codigo,estado_esperado,acao,responsavel_demo,estado_novo,registrado_em)
                VALUES(?,?,?,?,?,?,?)""",
                (data.operacao_id,data.codigo,data.estado_esperado,data.acao,data.responsavel_demo,target,stamp))
            return dict(db.execute("SELECT * FROM order_events WHERE operacao_id=?", (data.operacao_id,)).fetchone())

    def history(self, codigo=None, before=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid limit")
        clauses,args = [],[]
        if codigo is not None:
            clauses.append("codigo=?")
            args.append(codigo)
        if before is not None:
            clauses.append("sequencia<?")
            args.append(before)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows=[dict(r) for r in db.execute("SELECT * FROM order_events"+where+
                " ORDER BY sequencia DESC LIMIT ?",(*args,limit+1))]
        return {"eventos":rows[:limit],
                "proxima_pagina":rows[limit-1]["sequencia"] if len(rows)>limit else None}


def order_material_snapshot(orders, stock):
    available={r["codigo"]:r["disponivel"] for r in stock}
    units={r["codigo"]:r["unidade"] for r in stock}
    remaining=dict(available)
    demand,results={},[]
    active=sorted((r for r in orders if r["status"] in ACTIVE),
                  key=lambda r:(PRIORITY_ORDER[r["prioridade"]],r["prazo"],r["codigo"]))
    for order in active:
        details=[]
        for mat in order["materiais"]:
            code,qty=mat["codigo"],mat["quantidade"]
            demand[code]=demand.get(code,0)+qty
            details.append({"codigo":code,"unidade":units.get(code),"quantidade":qty,
                            "disponivel_simulado_antes":remaining.get(code,0),
                            "falta":max(0,qty-remaining.get(code,0)),"cadastrado":code in available})
        ready=all(m["falta"]==0 for m in details)
        if ready:
            for m in details:
                remaining[m["codigo"]]-=m["quantidade"]
        results.append({"codigo":order["codigo"],"status":order["status"],"prioridade":order["prioridade"],
                        "prazo":order["prazo"],"materiais":details,"sem_pendencia_material":ready,
                        "alocacao_simulada":ready and bool(details)})
    return {"ordens":results,"ordens_ativas":len(active),
            "ordens_com_pendencia":sum(not r["sem_pendencia_material"] for r in results),
            "necessidades":[{"codigo":code,"unidade":units.get(code),"demanda_total":qty,
                              "disponivel_inicial":available.get(code,0),
                              "falta_total":max(0,qty-available.get(code,0)),
                              "saldo_simulado":remaining.get(code,0)}
                             for code,qty in sorted(demand.items())],
            "reservas_reais_criadas":False}
