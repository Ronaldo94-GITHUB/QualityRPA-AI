"""IND02: single-instance, synthetic warehouse with transactional movements."""
import sqlite3
from contextlib import closing, contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field

MAX_QUANTITY = 1_000_000
MAX_MATERIALS = 200
APPLICATION_ID = 0x51525041  # QualityRPA demonstration inventory, not a secret.
Code = Annotated[str, Field(pattern=r"^DEMO-[A-Z0-9][A-Z0-9-]{0,23}$", max_length=29)]


class InventoryConflict(ValueError):
    pass


class InventoryMissing(ValueError):
    pass


class MaterialCreate(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    codigo: Code
    unidade: Literal["UN", "M", "KG", "L"]
    estoque_minimo: Annotated[int, Field(ge=0, le=MAX_QUANTITY)]


class StockMovement(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    operacao_id: str = Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)
    codigo: Code
    tipo: Literal["entrada", "saida", "reserva", "liberacao", "consumo_reservado"]
    quantidade: Annotated[int, Field(ge=1, le=MAX_QUANTITY)]


def now():
    return datetime.now(timezone.utc).isoformat()


def stock_row(row):
    result = dict(row)
    result["disponivel"] = result["estoque_fisico"] - result["reservado"]
    result["abaixo_minimo"] = result["disponivel"] < result["estoque_minimo"]
    return result


class InventoryStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if app_id == APPLICATION_ID and version == 1:
                # Do not silently recreate missing tables or reset an existing ledger.
                names = {r[0] for r in db.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"materials", "movements"} <= names:
                    raise sqlite3.DatabaseError("Invalid inventory schema")
                return
            if app_id != 0 or version != 0 or db.execute(
                "SELECT 1 FROM sqlite_master LIMIT 1"
            ).fetchone():
                raise sqlite3.DatabaseError("Not a new inventory database")
            db.execute("""CREATE TABLE materials (
                codigo TEXT PRIMARY KEY, unidade TEXT NOT NULL,
                estoque_minimo INTEGER NOT NULL CHECK(estoque_minimo BETWEEN 0 AND 1000000),
                estoque_fisico INTEGER NOT NULL DEFAULT 0 CHECK(estoque_fisico BETWEEN 0 AND 1000000),
                reservado INTEGER NOT NULL DEFAULT 0 CHECK(reservado BETWEEN 0 AND estoque_fisico),
                criado_em TEXT NOT NULL
            )""")
            db.execute("""CREATE TABLE movements (
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE,
                codigo TEXT NOT NULL REFERENCES materials(codigo),
                tipo TEXT NOT NULL CHECK(tipo IN ('entrada','saida','reserva','liberacao','consumo_reservado')),
                quantidade INTEGER NOT NULL CHECK(quantidade BETWEEN 1 AND 1000000),
                estoque_fisico INTEGER NOT NULL CHECK(estoque_fisico BETWEEN 0 AND 1000000),
                reservado INTEGER NOT NULL CHECK(reservado BETWEEN 0 AND estoque_fisico),
                criado_em TEXT NOT NULL
            )""")
            db.execute("CREATE INDEX movements_material ON movements(codigo, sequencia)")
            db.execute(f"PRAGMA application_id={APPLICATION_ID}")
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

    def create(self, data: MaterialCreate):
        with self.transaction() as db:
            row = db.execute("SELECT * FROM materials WHERE codigo=?", (data.codigo,)).fetchone()
            if row:
                if row["unidade"] != data.unidade or row["estoque_minimo"] != data.estoque_minimo:
                    raise InventoryConflict("Material already registered with different attributes")
                return stock_row(row)
            if db.execute("SELECT count(*) FROM materials").fetchone()[0] >= MAX_MATERIALS:
                raise InventoryConflict("Demonstration material limit")
            db.execute("INSERT INTO materials(codigo,unidade,estoque_minimo,criado_em) VALUES (?,?,?,?)",
                       (data.codigo, data.unidade, data.estoque_minimo, now()))
            return stock_row(db.execute("SELECT * FROM materials WHERE codigo=?", (data.codigo,)).fetchone())

    def list_materials(self):
        with self.connection() as db:
            return [stock_row(r) for r in db.execute("SELECT * FROM materials ORDER BY codigo")]

    def move(self, data: StockMovement):
        with self.transaction() as db:
            prior = db.execute("SELECT * FROM movements WHERE operacao_id=?", (data.operacao_id,)).fetchone()
            if prior:
                if (prior["codigo"], prior["tipo"], prior["quantidade"]) != (
                    data.codigo, data.tipo, data.quantidade
                ):
                    raise InventoryConflict("Operation ID reused with different payload")
                return dict(prior)
            row = db.execute("SELECT * FROM materials WHERE codigo=?", (data.codigo,)).fetchone()
            if row is None:
                raise InventoryMissing("Material not registered")
            physical, reserved, quantity = row["estoque_fisico"], row["reservado"], data.quantidade
            if data.tipo == "entrada":
                physical += quantity
            elif data.tipo == "saida":
                physical -= quantity
            elif data.tipo == "reserva":
                reserved += quantity
            elif data.tipo == "liberacao":
                reserved -= quantity
            else:  # consumo_reservado
                reserved -= quantity
                physical -= quantity
            if not 0 <= reserved <= physical <= MAX_QUANTITY:
                raise InventoryConflict("Movement exceeds available balance or limits")
            db.execute("UPDATE materials SET estoque_fisico=?, reservado=? WHERE codigo=?",
                       (physical, reserved, data.codigo))
            db.execute("""INSERT INTO movements
                (operacao_id,codigo,tipo,quantidade,estoque_fisico,reservado,criado_em)
                VALUES (?,?,?,?,?,?,?)""",
                       (data.operacao_id, data.codigo, data.tipo, quantity, physical, reserved, now()))
            return dict(db.execute("SELECT * FROM movements WHERE operacao_id=?", (data.operacao_id,)).fetchone())

    def list_movements(self, codigo=None, before=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid limit")
        clauses, args = [], []
        if codigo is not None:
            clauses.append("codigo=?")
            args.append(codigo)
        if before is not None:
            clauses.append("sequencia<?")
            args.append(before)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows = [dict(r) for r in db.execute(
                "SELECT * FROM movements" + where + " ORDER BY sequencia DESC LIMIT ?",
                (*args, limit + 1))]
        return {"movimentos": rows[:limit],
                "proxima_pagina": rows[limit-1]["sequencia"] if len(rows) > limit else None}
