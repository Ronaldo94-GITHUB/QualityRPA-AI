import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError

from app.assets import AssetStore, AssetCreate, PreventiveCreate, Completion
from app.inventory import InventoryStore, MaterialCreate, StockMovement
from app.work_orders import WorkOrderStore, WorkOrderCreate, OrderTransition, OrderConflict, OrderMissing, order_material_snapshot


def preventive(**changes):
    return WorkOrderCreate(**{"codigo":"DEMO-OS-P1","equipamento":"DEMO-M1","tipo":"preventiva",
                              "plano":"DEMO-PM-1","ciclo":"2026-12-27",**changes})


def corrective(**changes):
    return WorkOrderCreate(**{"codigo":"DEMO-OS-C1","equipamento":"DEMO-M1","tipo":"corretiva",
            "prazo":"2026-12-28","prioridade":"alta","duracao_minutos":60,"falha":"mecanica",
            "materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}],**changes})


def transition(**changes):
    return OrderTransition(**{"operacao_id":uuid4().hex,"codigo":"DEMO-OS-P1","estado_esperado":"aberta",
                               "acao":"aprovar","responsavel_demo":"DEMO-REVISOR","confirma_simulacao":True,**changes})


class WorkOrderTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        root=Path(self.tmp.name)
        self.path=root/"orders.sqlite"
        self.assets=AssetStore(root/"assets.sqlite")
        self.assets.create_asset(AssetCreate(codigo="DEMO-M1",categoria="maquina",setor="DEMO-SETOR",
                                             localizacao="DEMO-LOCAL",criticidade="alta"))
        self.assets.create_plan(PreventiveCreate(codigo="DEMO-PM-1",equipamento="DEMO-M1",tipo="troca_filtro",
            periodicidade_dias=30,primeiro_vencimento="2026-12-27",duracao_minutos=45,
            materiais=[{"codigo":"DEMO-FILTRO","quantidade":5}]))
        self.store=WorkOrderStore(self.path)
        self.store.create(preventive(),self.assets)
        self.inventory=InventoryStore(root/"inventory.sqlite")
        self.inventory.create(MaterialCreate(codigo="DEMO-FILTRO",unidade="UN",estoque_minimo=3))
        self.inventory.move(StockMovement(operacao_id=uuid4().hex,codigo="DEMO-FILTRO",tipo="entrada",quantidade=8))

    def test_preventive_snapshot_and_duplicate_cycle(self):
        row=self.store.list_orders()[0]
        self.assertEqual((row["prazo"],row["prioridade"],row["duracao_minutos"]),("2026-12-27","alta",45))
        self.assertEqual(row["materiais"],[{"codigo":"DEMO-FILTRO","quantidade":5}])
        self.assertEqual(self.store.create(preventive(),self.assets),row)
        with self.assertRaises(OrderConflict):
            self.store.create(preventive(codigo="DEMO-OS-P2"),self.assets)
        with self.assertRaises(OrderConflict):
            self.store.create(preventive(codigo="DEMO-OS-P2",ciclo="2026-12-28"),self.assets)
        with self.assertRaises(OrderConflict):
            self.store.create(corrective(codigo="DEMO-OS-P1"),self.assets)

    def test_corrective_validation_and_priority(self):
        row=self.store.create(corrective(),self.assets)
        self.assertEqual(row["status"],"aberta")
        self.assertEqual(row["falha"],"mecanica")
        with self.assertRaises(OrderConflict):
            self.store.create(corrective(codigo="DEMO-OS-C2",prioridade="normal"),self.assets)
        with self.assertRaises(OrderMissing):
            self.store.create(corrective(codigo="DEMO-OS-C2",equipamento="DEMO-MISSING"),self.assets)

    def test_state_machine_no_stock_or_plan_side_effects(self):
        stock=self.inventory.list_materials()
        movements=self.inventory.list_movements()
        plans=self.assets.list_plans()
        with self.assertRaises(OrderConflict):
            self.store.transition(transition(acao="iniciar"))
        events=[
            transition(),
            transition(estado_esperado="aprovada",acao="iniciar"),
            transition(estado_esperado="em_atendimento",acao="concluir"),
        ]
        first=self.store.transition(events[0])
        for event in events[1:]:
            self.store.transition(event)
        reopened=WorkOrderStore(self.path)
        self.assertEqual(reopened.list_orders()[0]["status"],"concluida")
        self.assertEqual(reopened.transition(events[0]),first)
        self.assertEqual(len(reopened.history()["eventos"]),3)
        with self.assertRaises(OrderConflict):
            reopened.transition(transition(estado_esperado="concluida",acao="cancelar"))
        self.assertEqual(self.inventory.list_materials(),stock)
        self.assertEqual(self.inventory.list_movements(),movements)
        self.assertEqual(self.assets.list_plans(),plans)
        self.assertEqual(self.assets.list_completions()["conclusoes"],[])

    def test_reject_cancel_and_filter(self):
        self.store.transition(transition(acao="rejeitar"))
        self.store.create(corrective(),self.assets)
        self.store.transition(transition(codigo="DEMO-OS-C1",acao="cancelar"))
        self.assertEqual([r["codigo"] for r in self.store.list_orders(status="rejeitada")],["DEMO-OS-P1"])
        self.assertEqual([r["codigo"] for r in self.store.list_orders(status="cancelada")],["DEMO-OS-C1"])
        with self.assertRaises(OrderConflict):
            self.store.create(preventive(codigo="DEMO-OS-P2"),self.assets)
        first=self.store.history(limit=1)
        second=self.store.history(before=first["proxima_pagina"],limit=1)
        self.assertEqual([first["eventos"][0]["sequencia"],second["eventos"][0]["sequencia"]],[2,1])
        self.assertIsNone(second["proxima_pagina"])

    def test_concurrent_transitions_and_conflicting_retry(self):
        event=transition()
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _:WorkOrderStore(self.path).transition(event),range(8)))
        self.assertTrue(all(r==results[0] for r in results))
        with self.assertRaises(OrderConflict):
            self.store.transition(event.model_copy(update={"responsavel_demo":"DEMO-OTHER"}))
        def start(_):
            try:
                WorkOrderStore(self.path).transition(transition(estado_esperado="aprovada",acao="iniciar"))
                return True
            except OrderConflict:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(start,range(8))),1)
        self.assertEqual(len(self.store.history()["eventos"]),2)

    def test_concurrent_duplicate_preventive(self):
        self.assets.complete(Completion(operacao_id=uuid4().hex,plano="DEMO-PM-1",
            vencimento_esperado="2026-12-27",data_conclusao="2026-12-28"))
        def create(i):
            try:
                WorkOrderStore(self.path).create(preventive(codigo=f"DEMO-OS-NEW-{i}",ciclo="2027-01-27"),self.assets)
                return True
            except OrderConflict:
                return False
        with ThreadPoolExecutor(max_workers=4) as pool:
            self.assertEqual(sum(pool.map(create,range(6))),1)
        self.assertEqual(len(self.store.list_orders()),2)
        self.assertEqual(self.store.create(preventive(),self.assets)["ciclo"],"2026-12-27")

    def test_snapshot_shared_stock_without_duplicate_allocation(self):
        self.store.create(corrective(prioridade="critica"),self.assets)
        stock=self.inventory.list_materials()
        m=order_material_snapshot(self.store.list_orders(),stock)
        self.assertEqual(m["ordens"][0]["codigo"],"DEMO-OS-C1")
        self.assertEqual(m["ordens_com_pendencia"],1)
        self.assertEqual(m["necessidades"][0]["falta_total"],2)
        self.assertEqual(m["necessidades"][0]["saldo_simulado"],3)
        self.assertFalse(m["reservas_reais_criadas"])
        self.assertEqual(self.inventory.list_materials(),stock)
        self.store.transition(transition(codigo="DEMO-OS-C1",acao="cancelar"))
        m=order_material_snapshot(self.store.list_orders(),stock)
        self.assertEqual(m["ordens_ativas"],1)
        self.assertEqual(m["ordens_com_pendencia"],0)

    def test_database_identity(self):
        other=Path(self.tmp.name)/"other.sqlite"
        with closing(sqlite3.connect(other)) as db,db:
            db.execute("CREATE TABLE original(x TEXT)")
            db.execute("INSERT INTO original VALUES('keep')")
        original=other.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            WorkOrderStore(other)
        self.assertEqual(other.read_bytes(),original)
        other.unlink()
        with self.assertRaises(sqlite3.DatabaseError):
            AssetStore(self.path)

    def test_strict_validation(self):
        for changes in [{"prioridade":"alta"},{"ciclo":"2026-02-30"},{"plano":None}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                preventive(**changes)
        for changes in [{"prazo":None},{"duracao_minutos":True},{"materiais":[{"codigo":"DEMO-A","quantidade":1}]*2},
                        {"plano":"DEMO-PM-1"},{"equipamento":"REAL"}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                corrective(**changes)
        for changes in [{"confirma_simulacao":False},{"confirma_simulacao":1},{"responsavel_demo":"real person"}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                transition(**changes)
