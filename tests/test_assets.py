import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError

from app.assets import AssetConflict, AssetMissing, AssetStore, AssetCreate, PreventiveCreate, Completion, ScheduleWindow
from app.inventory import InventoryStore, MaterialCreate, StockMovement


def asset(**changes):
    return AssetCreate(**{"codigo":"DEMO-M1","categoria":"maquina","setor":"DEMO-PRODUCAO",
                          "localizacao":"DEMO-LINHA-1","criticidade":"alta",**changes})


def preventive(**changes):
    return PreventiveCreate(**{"codigo":"DEMO-PM-1","equipamento":"DEMO-M1",
        "tipo":"troca_filtro","periodicidade_dias":30,"primeiro_vencimento":"2026-12-27",
        "duracao_minutos":60,"materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}],**changes})


def completion(**changes):
    return Completion(**{"operacao_id":uuid4().hex,"plano":"DEMO-PM-1",
        "vencimento_esperado":"2026-12-27","data_conclusao":"2026-12-28",**changes})


class AssetTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"assets.sqlite"
        self.store=AssetStore(self.path)
        self.store.create_asset(asset())
        self.store.create_plan(preventive())

    def test_registry_persistence_and_conflicts(self):
        self.assertEqual(self.store.create_asset(asset()),self.store.list_assets()[0])
        with self.assertRaises(AssetConflict):
            self.store.create_asset(asset(setor="DEMO-OUTRO"))
        with self.assertRaises(AssetMissing):
            self.store.create_plan(preventive(codigo="DEMO-PM-X",equipamento="DEMO-MISSING"))
        with self.assertRaises(AssetConflict):
            self.store.create_plan(preventive(periodicidade_dias=31))
        reopened=AssetStore(self.path)
        self.assertEqual(reopened.list_assets()[0]["criticidade"],"alta")
        self.assertEqual(reopened.list_plans()[0]["proximo_vencimento"],"2026-12-27")

    def test_recurrence_and_idempotent_replay(self):
        event=completion()
        result=self.store.complete(event)
        self.assertEqual(result["proximo_vencimento"],"2027-01-27")
        next_event=completion(vencimento_esperado="2027-01-27",data_conclusao="2027-01-25")
        self.assertEqual(self.store.complete(next_event)["proximo_vencimento"],"2027-02-24")
        reopened=AssetStore(self.path)
        self.assertEqual(reopened.complete(event),result)
        self.assertEqual(reopened.create_plan(preventive())["proximo_vencimento"],"2027-02-24")
        self.assertEqual(reopened.list_plans()[0]["ultima_conclusao"],"2027-01-25")
        self.assertEqual(len(reopened.list_completions()["conclusoes"]),2)
        with self.assertRaises(AssetConflict):
            reopened.complete(event.model_copy(update={"data_conclusao":"2026-12-29"}))

    def test_old_cycles_and_invalid_dates_do_not_change_history(self):
        with self.assertRaises(AssetConflict):
            self.store.complete(completion(data_conclusao="2026-11-27"))
        first=self.store.complete(completion())
        for event in [completion(),completion(vencimento_esperado=first["proximo_vencimento"],data_conclusao="2026-12-28")]:
            with self.assertRaises(AssetConflict):
                self.store.complete(event)
        self.assertEqual(len(self.store.list_completions()["conclusoes"]),1)
        self.assertEqual(self.store.list_plans()[0]["proximo_vencimento"],first["proximo_vencimento"])

    def test_concurrent_same_cycle_only_one_winner(self):
        def execute(_):
            try:
                AssetStore(self.path).complete(completion())
                return True
            except AssetConflict:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(execute,range(8))),1)
        self.assertEqual(len(self.store.list_completions()["conclusoes"]),1)

    def test_concurrent_idempotent_retry(self):
        event=completion()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _:AssetStore(self.path).complete(event),range(8)))
        self.assertTrue(all(result==results[0] for result in results))
        self.assertEqual(len(self.store.list_completions()["conclusoes"]),1)

    def test_schedule_shared_stock_read_only(self):
        self.store.create_asset(asset(codigo="DEMO-M2",criticidade="critica"))
        self.store.create_plan(preventive(codigo="DEMO-PM-2",equipamento="DEMO-M2"))
        inv=InventoryStore(Path(self.tmp.name)/"inventory.sqlite")
        inv.create(MaterialCreate(codigo="DEMO-FILTRO",unidade="UN",estoque_minimo=3))
        inv.move(StockMovement(operacao_id=uuid4().hex,codigo="DEMO-FILTRO",tipo="entrada",quantidade=8))
        stock=inv.list_materials()
        history=inv.list_movements()
        result=self.store.schedule(ScheduleWindow(data_referencia="2026-12-27",horizonte_dias=7),stock)
        self.assertEqual(result["tarefas"][0]["codigo"],"DEMO-PM-2")
        self.assertEqual(result["tarefas_com_pendencia"],1)
        self.assertEqual(result["necessidades"][0]["falta_total"],2)
        self.assertFalse(result["reservas_reais_criadas"])
        self.assertEqual(inv.list_materials(),stock)
        self.assertEqual(inv.list_movements(),history)
        self.assertEqual(self.store.list_completions()["conclusoes"],[])

    def test_history_pagination(self):
        event=completion()
        self.store.complete(event)
        self.store.complete(completion(vencimento_esperado="2027-01-27",data_conclusao="2027-01-27"))
        first=self.store.list_completions(plano=event.plano,limit=1)
        second=self.store.list_completions(plano=event.plano,before=first["proxima_pagina"],limit=1)
        self.assertEqual(first["conclusoes"][0]["sequencia"],2)
        self.assertEqual(second["conclusoes"][0]["sequencia"],1)
        self.assertIsNone(second["proxima_pagina"])

    def test_database_identity_protects_unrelated_data(self):
        other=Path(self.tmp.name)/"other.sqlite"
        with closing(sqlite3.connect(other)) as db,db:
            db.execute("CREATE TABLE original(value TEXT)")
            db.execute("INSERT INTO original VALUES ('preserve')")
        original=other.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            AssetStore(other)
        self.assertEqual(other.read_bytes(),original)
        other.unlink()
        with self.assertRaises(sqlite3.DatabaseError):
            InventoryStore(self.path)

    def test_input_validation_and_empty_schedule(self):
        for changes in [{"codigo":"REAL-M1"},{"criticidade":"invalid"},{"setor":"real data"}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                asset(**changes)
        for changes in [{"periodicidade_dias":0},{"periodicidade_dias":True},{"primeiro_vencimento":"2026-02-30"},
                        {"materiais":[{"codigo":"DEMO-A","quantidade":1}]*2}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                preventive(**changes)
        with self.assertRaises(ValidationError):
            completion(data_conclusao="2101-01-01")
        empty=AssetStore(Path(self.tmp.name)/"empty.sqlite")
        with self.assertRaises(AssetConflict):
            empty.schedule(ScheduleWindow(data_referencia="2026-12-27",horizonte_dias=7),[])
