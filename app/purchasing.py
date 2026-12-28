"""IND06: local synthetic purchasing, with no external orders, payments or stock writes."""
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.inventory import Code, MAX_QUANTITY, now
from app.maintenance_planning import MaterialQuantity
from app.work_orders import order_material_snapshot

APP_ID = 0x51525044
MAX_REQUESTS = 300
MAX_SUPPLIERS = 200
MAX_QUOTES = 10
Status = Literal["aberta", "aprovada", "recebida", "rejeitada", "cancelada"]
Action = Literal["aprovar", "rejeitar", "cancelar", "receber"]
ACTIVE = {"aberta", "aprovada"}
TRANSITIONS = {
    ("aberta", "aprovar"): "aprovada",
    ("aberta", "rejeitar"): "rejeitada",
    ("aberta", "cancelar"): "cancelada",
    ("aprovada", "cancelar"): "cancelada",
    ("aprovada", "receber"): "recebida",
}


class PurchaseConflict(ValueError):
    pass


class PurchaseMissing(ValueError):
    pass


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class SupplierCreate(StrictModel):
    codigo: Code
    categoria: Literal["materiais", "pecas", "consumiveis", "geral"]


class PurchaseCreate(StrictModel):
    codigo: Code
    material: Code
    quantidade: MaterialQuantity
    solicitante_demo: Code


class QuoteCreate(StrictModel):
    solicitacao: Code
    fornecedor: Code
    preco_unitario_centavos: Annotated[int, Field(ge=1, le=100_000_000)]
    frete_centavos: Annotated[int, Field(ge=0, le=100_000_000)]
    prazo_dias: Annotated[int, Field(ge=0, le=365)]


class PurchaseTransition(StrictModel):
    operacao_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    codigo: Code
    estado_esperado: Status
    acao: Action
    responsavel_demo: Code
    fornecedor: Code | None = None
    quantidade_recebida: MaterialQuantity | None = None
    confirma_simulacao: bool

    @field_validator("confirma_simulacao")
    @classmethod
    def confirm(cls, value):
        if not value:
            raise ValueError("Explicit simulation confirmation required")
        return value

    @model_validator(mode="after")
    def fields_for_action(self):
        if (self.acao == "aprovar") != (self.fornecedor is not None):
            raise ValueError("Supplier must be selected only on approval")
        if (self.acao == "receber") != (self.quantidade_recebida is not None):
            raise ValueError("Receipt quantity required only for receiving")
        return self


def shortage_snapshot(stock, orders, purchases):
    """Conservative, read-only snapshot: max of minimum shortfall and OS deficit."""
    demand = {r["codigo"]: r for r in order_material_snapshot(orders, stock)["necessidades"]}
    available = {r["codigo"]: r for r in stock}
    requests = {r["material"]: r for r in purchases if r["status"] in ACTIVE}
    result = []
    for code in sorted(available.keys() | demand.keys()):
        item = available.get(code)
        needed = demand.get(code, {}).get("demanda_total", 0)
        on_hand = item["disponivel"] if item else 0
        minimum = item["estoque_minimo"] if item else 0
        shortage = max(0, minimum - on_hand, needed - on_hand)
        active = requests.get(code)
        if shortage or active:
            result.append({"material": code, "cadastrado": item is not None,
                "unidade": item["unidade"] if item else None,
                "disponivel": on_hand, "estoque_minimo": minimum, "demanda_os": needed,
                "falta": shortage, "solicitacao_ativa": active["codigo"] if active else None,
                "quantidade_sugerida": min(shortage, MAX_QUANTITY) if item and not active else 0})
    return result


class PurchaseStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if app_id == APP_ID and version == 1:
                if not {"suppliers", "purchase_requests", "quotes", "purchase_events"} <= tables:
                    raise sqlite3.DatabaseError("Invalid purchasing schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new purchasing database")
            db.execute("""CREATE TABLE suppliers(
                codigo TEXT PRIMARY KEY,categoria TEXT NOT NULL,criado_em TEXT NOT NULL)""")
            db.execute("""CREATE TABLE purchase_requests(
                codigo TEXT PRIMARY KEY,material TEXT NOT NULL,quantidade INTEGER NOT NULL
                    CHECK(quantidade BETWEEN 1 AND 1000000),
                unidade TEXT NOT NULL,solicitante_demo TEXT NOT NULL,
                falta_snapshot INTEGER NOT NULL,disponivel_snapshot INTEGER NOT NULL,
                demanda_os_snapshot INTEGER NOT NULL,estoque_minimo_snapshot INTEGER NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('aberta','aprovada','recebida','rejeitada','cancelada')),
                fornecedor_selecionado TEXT REFERENCES suppliers(codigo),
                total_centavos INTEGER,quantidade_recebida INTEGER,
                criado_em TEXT NOT NULL,atualizado_em TEXT NOT NULL)""")
            db.execute("""CREATE UNIQUE INDEX one_active_request ON purchase_requests(material)
                WHERE status IN ('aberta','aprovada')""")
            db.execute("""CREATE TABLE quotes(
                solicitacao TEXT NOT NULL REFERENCES purchase_requests(codigo),
                fornecedor TEXT NOT NULL REFERENCES suppliers(codigo),
                preco_unitario_centavos INTEGER NOT NULL CHECK(preco_unitario_centavos BETWEEN 1 AND 100000000),
                frete_centavos INTEGER NOT NULL CHECK(frete_centavos BETWEEN 0 AND 100000000),
                prazo_dias INTEGER NOT NULL CHECK(prazo_dias BETWEEN 0 AND 365),
                total_centavos INTEGER NOT NULL,criado_em TEXT NOT NULL,
                PRIMARY KEY(solicitacao,fornecedor))""")
            db.execute("""CREATE TABLE purchase_events(
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE,codigo TEXT NOT NULL REFERENCES purchase_requests(codigo),
                estado_esperado TEXT NOT NULL,acao TEXT NOT NULL,responsavel_demo TEXT NOT NULL,
                fornecedor TEXT,quantidade_recebida INTEGER,estado_novo TEXT NOT NULL,
                registrado_em TEXT NOT NULL)""")
            db.execute("CREATE INDEX purchase_history ON purchase_events(codigo,sequencia)")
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

    def supplier(self, data):
        with self.transaction() as db:
            old = db.execute("SELECT * FROM suppliers WHERE codigo=?", (data.codigo,)).fetchone()
            if old:
                if old["categoria"] != data.categoria:
                    raise PurchaseConflict("Supplier code reused")
                return dict(old)
            if db.execute("SELECT count(*) FROM suppliers").fetchone()[0] >= MAX_SUPPLIERS:
                raise PurchaseConflict("Supplier limit")
            db.execute("INSERT INTO suppliers VALUES(?,?,?)", (data.codigo,data.categoria,now()))
            return dict(db.execute("SELECT * FROM suppliers WHERE codigo=?", (data.codigo,)).fetchone())

    def suppliers(self):
        with self.connection() as db:
            return [dict(r) for r in db.execute("SELECT * FROM suppliers ORDER BY codigo")]

    def list_requests(self, status=None):
        with self.connection() as db:
            rows = db.execute("SELECT * FROM purchase_requests ORDER BY codigo") if status is None else db.execute(
                "SELECT * FROM purchase_requests WHERE status=? ORDER BY codigo", (status,))
            return [dict(r) for r in rows]

    def create(self, data, inventory, orders):
        with self.transaction() as db:
            old = db.execute("SELECT * FROM purchase_requests WHERE codigo=?", (data.codigo,)).fetchone()
            if old:
                if any(old[k] != v for k,v in data.model_dump().items()):
                    raise PurchaseConflict("Request code reused differently")
                return dict(old)
            if db.execute("SELECT count(*) FROM purchase_requests").fetchone()[0] >= MAX_REQUESTS:
                raise PurchaseConflict("Request limit")
            if db.execute("SELECT 1 FROM purchase_requests WHERE material=? AND status IN ('aberta','aprovada')",
                          (data.material,)).fetchone():
                raise PurchaseConflict("Material already has an active request")
            stock = inventory.list_materials()
            if not any(r["codigo"] == data.material for r in stock):
                raise PurchaseMissing("Material not registered")
            needs = shortage_snapshot(stock, orders.list_orders(), [])
            need = next((r for r in needs if r["material"] == data.material), None)
            if need is None or data.quantidade > need["quantidade_sugerida"]:
                raise PurchaseConflict("Request exceeds the current synthetic shortage")
            stamp = now()
            db.execute("""INSERT INTO purchase_requests(codigo,material,quantidade,unidade,solicitante_demo,
                falta_snapshot,disponivel_snapshot,demanda_os_snapshot,estoque_minimo_snapshot,status,criado_em,atualizado_em)
                VALUES(?,?,?,?,?,?,?,?,?,'aberta',?,?)""",
                (data.codigo,data.material,data.quantidade,need["unidade"],data.solicitante_demo,
                 need["falta"],need["disponivel"],need["demanda_os"],need["estoque_minimo"],stamp,stamp))
            return dict(db.execute("SELECT * FROM purchase_requests WHERE codigo=?", (data.codigo,)).fetchone())

    def quote(self, data):
        with self.transaction() as db:
            old = db.execute("SELECT * FROM quotes WHERE solicitacao=? AND fornecedor=?",
                             (data.solicitacao,data.fornecedor)).fetchone()
            if old:
                if any(old[k] != v for k,v in data.model_dump().items()):
                    raise PurchaseConflict("Quote already recorded with different values")
                return dict(old)
            req = db.execute("SELECT * FROM purchase_requests WHERE codigo=?", (data.solicitacao,)).fetchone()
            if not req or not db.execute("SELECT 1 FROM suppliers WHERE codigo=?", (data.fornecedor,)).fetchone():
                raise PurchaseMissing("Request or supplier not registered")
            if req["status"] != "aberta":
                raise PurchaseConflict("Quotes permitted only for open requests")
            if db.execute("SELECT count(*) FROM quotes WHERE solicitacao=?", (data.solicitacao,)).fetchone()[0] >= MAX_QUOTES:
                raise PurchaseConflict("Quote limit")
            total = req["quantidade"] * data.preco_unitario_centavos + data.frete_centavos
            db.execute("INSERT INTO quotes VALUES(?,?,?,?,?,?,?)",
                (data.solicitacao,data.fornecedor,data.preco_unitario_centavos,data.frete_centavos,
                 data.prazo_dias,total,now()))
            return dict(db.execute("SELECT * FROM quotes WHERE solicitacao=? AND fornecedor=?",
                                   (data.solicitacao,data.fornecedor)).fetchone())

    def quotes(self, codigo):
        with self.connection() as db:
            if not db.execute("SELECT 1 FROM purchase_requests WHERE codigo=?", (codigo,)).fetchone():
                raise PurchaseMissing("Request not registered")
            return [dict(r) for r in db.execute("""SELECT * FROM quotes WHERE solicitacao=?
                ORDER BY total_centavos,prazo_dias,fornecedor""", (codigo,))]

    def transition(self, data):
        with self.transaction() as db:
            old = db.execute("SELECT * FROM purchase_events WHERE operacao_id=?", (data.operacao_id,)).fetchone()
            if old:
                if any(old[k] != v for k,v in data.model_dump(exclude={"confirma_simulacao"}).items()):
                    raise PurchaseConflict("Operation ID reused differently")
                return dict(old)
            req = db.execute("SELECT * FROM purchase_requests WHERE codigo=?", (data.codigo,)).fetchone()
            if not req:
                raise PurchaseMissing("Request not registered")
            target = TRANSITIONS.get((data.estado_esperado,data.acao))
            if req["status"] != data.estado_esperado or not target:
                raise PurchaseConflict("State changed or transition not allowed")
            if data.acao in {"aprovar", "rejeitar", "receber"} and data.responsavel_demo == req["solicitante_demo"]:
                raise PurchaseConflict("Use a distinct declared reviewer or receiver")
            if data.acao == "aprovar":
                q = db.execute("SELECT * FROM quotes WHERE solicitacao=? AND fornecedor=?",
                               (data.codigo,data.fornecedor)).fetchone()
                count = db.execute("SELECT count(*) FROM quotes WHERE solicitacao=?", (data.codigo,)).fetchone()[0]
                if not q or count < 2:
                    raise PurchaseConflict("Two quotes and an explicit selection required")
                db.execute("UPDATE purchase_requests SET fornecedor_selecionado=?,total_centavos=? WHERE codigo=?",
                           (data.fornecedor,q["total_centavos"],data.codigo))
            if data.acao == "receber":
                if data.quantidade_recebida != req["quantidade"]:
                    raise PurchaseConflict("Only full synthetic receipt supported")
                db.execute("UPDATE purchase_requests SET quantidade_recebida=? WHERE codigo=?",
                           (data.quantidade_recebida,data.codigo))
            stamp = now()
            db.execute("UPDATE purchase_requests SET status=?,atualizado_em=? WHERE codigo=?", (target,stamp,data.codigo))
            db.execute("""INSERT INTO purchase_events(operacao_id,codigo,estado_esperado,acao,responsavel_demo,
                fornecedor,quantidade_recebida,estado_novo,registrado_em) VALUES(?,?,?,?,?,?,?,?,?)""",
                (data.operacao_id,data.codigo,data.estado_esperado,data.acao,data.responsavel_demo,
                 data.fornecedor,data.quantidade_recebida,target,stamp))
            return dict(db.execute("SELECT * FROM purchase_events WHERE operacao_id=?", (data.operacao_id,)).fetchone())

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
            rows = [dict(r) for r in db.execute("SELECT * FROM purchase_events"+where+
                " ORDER BY sequencia DESC LIMIT ?", (*args,limit+1))]
            return {"eventos": rows[:limit],
                    "proxima_pagina": rows[limit-1]["sequencia"] if len(rows)>limit else None}
