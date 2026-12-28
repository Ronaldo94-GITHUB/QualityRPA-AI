import sqlite3
import unittest
from contextlib import closing
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError

from app.inventory import (
    InventoryStore, InventoryConflict, InventoryMissing, MaterialCreate, StockMovement
)


class InventoryTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "stock.sqlite"
        self.store = InventoryStore(self.path)
        self.material = MaterialCreate(codigo="DEMO-FILTRO", unidade="UN", estoque_minimo=3)
        self.store.create(self.material)

    def movement(self, tipo, quantidade, /, **updates):
        return StockMovement(**{"operacao_id": uuid4().hex, "codigo": self.material.codigo,
                                "tipo": tipo, "quantidade": quantidade, **updates})

    def test_full_lifecycle_and_persistence(self):
        for kind, quantity, expected in [
            ("entrada", 12, (12, 0)), ("reserva", 2, (12, 2)),
            ("saida", 3, (9, 2)), ("liberacao", 1, (9, 1)),
            ("consumo_reservado", 1, (8, 0))
        ]:
            result = self.store.move(self.movement(kind, quantity))
            self.assertEqual((result["estoque_fisico"], result["reservado"]), expected)
        reopened = InventoryStore(self.path)
        row = reopened.list_materials()[0]
        self.assertEqual((row["estoque_fisico"], row["reservado"], row["disponivel"]), (8, 0, 8))
        self.assertEqual(len(reopened.list_movements()["movimentos"]), 5)

    def test_creation_idempotent_and_conflict(self):
        self.store.move(self.movement("entrada", 12))
        self.assertEqual(self.store.create(self.material)["estoque_fisico"], 12)
        with self.assertRaises(InventoryConflict):
            self.store.create(self.material.model_copy(update={"estoque_minimo": 4}))

    def test_no_negative_and_rollback(self):
        self.store.move(self.movement("entrada", 12))
        self.store.move(self.movement("reserva", 10))
        for kind, n in [("saida", 3), ("reserva", 3), ("liberacao", 11),
                        ("consumo_reservado", 11), ("entrada", 1_000_000)]:
            with self.subTest(kind=kind), self.assertRaises(InventoryConflict):
                self.store.move(self.movement(kind, n))
        self.assertEqual(len(self.store.list_movements()["movimentos"]), 2)
        row = self.store.list_materials()[0]
        self.assertEqual(row["disponivel"], 2)
        self.assertTrue(row["abaixo_minimo"])

    def test_idempotent_replay_after_other_movement(self):
        move = self.movement("entrada", 12)
        original = self.store.move(move)
        self.store.move(self.movement("saida", 2))
        self.assertEqual(InventoryStore(self.path).move(move), original)
        self.assertEqual(self.store.list_materials()[0]["estoque_fisico"], 10)
        with self.assertRaises(InventoryConflict):
            self.store.move(move.model_copy(update={"quantidade": 13}))
        self.assertEqual(len(self.store.list_movements()["movimentos"]), 2)

    def test_concurrent_duplicate(self):
        move = self.movement("entrada", 12)
        with ThreadPoolExecutor(max_workers=4) as pool:
            results = list(pool.map(lambda _: InventoryStore(self.path).move(move), range(8)))
        self.assertTrue(all(r == results[0] for r in results))
        self.assertEqual(self.store.list_materials()[0]["estoque_fisico"], 12)
        self.assertEqual(len(self.store.list_movements()["movimentos"]), 1)

    def test_concurrent_conflicting_withdrawal(self):
        self.store.move(self.movement("entrada", 10))
        def withdraw(_):
            try:
                InventoryStore(self.path).move(self.movement("saida", 6))
                return True
            except InventoryConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(withdraw, range(2)))
        self.assertEqual(sum(results), 1)
        self.assertEqual(self.store.list_materials()[0]["disponivel"], 4)

    def test_history_pagination_and_filters(self):
        other = MaterialCreate(codigo="DEMO-B", unidade="UN", estoque_minimo=0)
        self.store.create(other)
        for i in range(4):
            self.store.move(self.movement("entrada", 1))
        self.store.move(self.movement("entrada", 1, codigo=other.codigo))
        first = self.store.list_movements(codigo=self.material.codigo, limit=2)
        second = self.store.list_movements(codigo=self.material.codigo, before=first["proxima_pagina"], limit=2)
        self.assertEqual([r["sequencia"] for r in first["movimentos"] + second["movimentos"]], [4,3,2,1])
        self.assertIsNone(second["proxima_pagina"])

    def test_non_inventory_database_preserved(self):
        other = Path(self.tmp.name) / "other.sqlite"
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("CREATE TABLE original(value TEXT)")
            db.execute("INSERT INTO original VALUES ('keep')")
        original = other.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            InventoryStore(other)
        self.assertEqual(other.read_bytes(), original)
        # Exercise Windows cleanup immediately: neither fixture nor rejected store may retain a handle.
        other.unlink()
        self.assertFalse(other.exists())

    def test_missing_material_and_validation(self):
        with self.assertRaises(InventoryMissing):
            self.store.move(self.movement("entrada", 1, codigo="DEMO-MISSING"))
        for changes in [{"quantidade": True}, {"quantidade": 0},
                        {"quantidade": 1_000_001}, {"codigo": "REAL-1"},
                        {"tipo": "compra"}, {"operacao_id": "wrong"}, {"extra": True}]:
            with self.subTest(changes=changes), self.assertRaises(ValidationError):
                self.movement("entrada", 1, **changes)
