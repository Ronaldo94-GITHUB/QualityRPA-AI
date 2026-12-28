import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.warehouse import (WarehouseStore,WarehouseConflict,WarehouseMissing,Location,Receipt,Pick,Transition,CycleCount,context)
from app.inventory import InventoryStore,MaterialCreate,StockMovement
from app.purchasing import PurchaseStore,PurchaseCreate
from app.production_planning import ProductionStore,Shift,Order
from test_production_planning import shift,order


def location(**kw):
    return {"codigo":"DEMO-A1","unidade":"UN","capacidade":1000,"confirma_simulacao":True,**kw}


def receipt(**kw):
    return {"codigo":"DEMO-L1","material":"DEMO-MAT","endereco":"DEMO-A1","unidade":"UN","quantidade":100,
            "data_recebimento":"2026-12-01","validade":"2027-02-01","responsavel_demo":"DEMO-RECEB",
            "confirma_simulacao":True,**kw}


def pick(**kw):
    return {"codigo":"DEMO-P1","material":"DEMO-MAT","unidade":"UN","quantidade":30,"politica":"FIFO",
            "data_referencia":"2027-01-01","responsavel_demo":"DEMO-PICK","confirma_simulacao":True,**kw}


def event(**kw):
    return {"codigo":"DEMO-P1","operacao_id":uuid4().hex,"estado_esperado":"separado","acao":"expedir",
            "data_referencia":"2027-01-01","ator_demo":"DEMO-REV","evidencia_demo":"DEMO-EVID",
            "confirma_simulacao":True,**kw}


def count(**kw):
    return {"codigo":"DEMO-C1","lote":"DEMO-L1","quantidade_contada":70,"data_referencia":"2027-01-01",
            "responsavel_demo":"DEMO-CONT","evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class WarehouseTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.path=self.folder/"warehouse.sqlite"
        self.store=WarehouseStore(self.path)

    def receive(self,**kw):
        return self.store.receive(Receipt(**receipt(**kw)))

    def pick(self,**kw):
        return self.store.pick(Pick(**pick(**kw)))

    def event(self,**kw):
        return self.store.transition(Transition(**event(**kw)))

    def test_capacity_unit_and_immutable_receipts(self):
        a=Location(**location(capacidade=100))
        self.assertEqual(self.store.location(a),self.store.location(a))
        self.assertEqual(self.receive(),self.receive())
        for kw in ({"codigo":"DEMO-L2","quantidade":1},{"codigo":"DEMO-L2","unidade":"KG"},{"quantidade":99}):
            with self.subTest(kw=kw):
                with self.assertRaises(WarehouseConflict):
                    self.receive(**kw)
        self.store.location(Location(**location(codigo="DEMO-KG",unidade="KG")))
        with self.assertRaises(WarehouseConflict):
            self.receive(codigo="DEMO-L2",endereco="DEMO-KG",unidade="KG")
        with self.assertRaises(WarehouseMissing):
            self.receive(codigo="DEMO-L2",endereco="DEMO-NONE")
        self.assertEqual(self.store.overview()["enderecos"][0]["ocupado"],100)

    def test_fifo_fefo_exclusions_and_multilot_allocation(self):
        self.store.location(Location(**location()))
        for kw in ({},{"codigo":"DEMO-L2","data_recebimento":"2026-12-02","validade":"2027-01-05"},
                   {"codigo":"DEMO-L3","data_recebimento":"2026-11-20","validade":"2026-12-31"},
                   {"codigo":"DEMO-L4","data_recebimento":"2027-01-02","validade":"2027-02-05"},
                   {"codigo":"DEMO-L5","data_recebimento":"2026-11-25","validade":None}):
            self.receive(**kw)
        r=self.pick(quantidade=120)
        self.assertEqual([(x["lote"],x["quantidade"]) for x in r["alocacoes"]],[("DEMO-L5",100),("DEMO-L1",20)])
        self.assertEqual(self.pick(quantidade=120),r)
        f=self.pick(codigo="DEMO-P2",quantidade=120,politica="FEFO")
        self.assertEqual([(x["lote"],x["quantidade"]) for x in f["alocacoes"]],[("DEMO-L2",100),("DEMO-L1",20)])
        before=self.store.overview()
        with self.assertRaises(WarehouseConflict):
            self.pick(codigo="DEMO-P3",quantidade=61)
        self.assertEqual(before,self.store.overview())
        self.assertEqual(self.store.indicators("2027-01-01")["lotes_vencidos"],1)

    def test_allocation_bound_and_fifo_tie_order(self):
        self.store.location(Location(**location()))
        # Codes intentionally reverse order to distinguish receipt sequence.
        for i in range(31,0,-1):
            self.receive(codigo=f"DEMO-L{i}",quantidade=1)
        before=self.store.overview()
        with self.assertRaises(WarehouseConflict):
            self.pick(quantidade=31)
        self.assertEqual(before,self.store.overview())
        r=self.pick(quantidade=30)
        self.assertEqual(len(r["alocacoes"]),30)
        self.assertEqual(r["alocacoes"][0]["lote"],"DEMO-L31")
        self.assertEqual(r["alocacoes"][-1]["lote"],"DEMO-L2")

    def test_dispatch_cancel_replay_and_trace(self):
        self.store.location(Location(**location()))
        self.receive()
        self.pick()
        self.pick(codigo="DEMO-P2",quantidade=20)
        self.assertEqual(self.store.trace("DEMO-L1")["lote"]["reservado"],50)
        with self.assertRaises(WarehouseConflict):
            self.event(ator_demo="DEMO-PICK")
        with self.assertRaises(WarehouseConflict):
            self.event(data_referencia="2027-02-02")
        with self.assertRaises(WarehouseConflict):
            self.event(data_referencia="2026-12-31")
        e=Transition(**event())
        first=self.store.transition(e)
        self.assertEqual(first["estado_novo"],"expedido")
        self.assertEqual(WarehouseStore(self.path).transition(e),first)
        with self.assertRaises(WarehouseConflict):
            self.store.transition(e.model_copy(update={"evidencia_demo":"DEMO-DIFF"}))
        with self.assertRaises(WarehouseConflict):
            self.event()
        with self.assertRaises(WarehouseConflict):
            self.event(codigo="DEMO-P2",acao="cancelar")
        self.event(codigo="DEMO-P2",acao="cancelar",ator_demo="DEMO-PICK",data_referencia="2027-02-02")
        trace=self.store.trace("DEMO-L1")
        self.assertEqual((trace["lote"]["saldo"],trace["lote"]["reservado"]), (70,0))
        self.assertEqual(len(trace["eventos"]),2)
        self.assertEqual(len(trace["separacoes"]),2)
        self.assertEqual(self.store.overview()["enderecos"][0]["ocupado"],70)

    def test_cyclic_count_snapshot_no_adjustment(self):
        self.store.location(Location(**location()))
        self.receive()
        d=CycleCount(**count(quantidade_contada=95))
        c=self.store.cycle_count(d)
        self.assertEqual((c["saldo_esperado_atual"],c["divergencia"],c["saldo_ajustado"]),(100,-5,False))
        self.pick()
        self.event()
        self.assertEqual(self.store.cycle_count(d),c)
        self.store.cycle_count(CycleCount(**count(codigo="DEMO-C2",quantidade_contada=70)))
        metrics=self.store.indicators("2027-01-01")
        self.assertEqual((metrics["contagens_divergentes"],metrics["acuracia_contagens_pct"]),(1,50))
        self.assertEqual(metrics["saldo_logistico_UN"],70)
        self.assertEqual(metrics["saldo_logistico_KG"],0)
        self.assertEqual(len(self.store.trace("DEMO-L1")["contagens"]),2)

    def test_validation(self):
        for model,payload in ((Location,location(capacidade=True)),(Receipt,receipt(validade="2026-11-30")),
                              (Receipt,receipt(codigo="REAL-1")),(Receipt,receipt(confirma_simulacao=False)),
                              (Receipt,receipt(quantidade="10")),(Pick,pick(politica="LIFO")),
                              (Pick,pick(data_referencia="2027-02-30")),(Transition,event(operacao_id="invalid")),
                              (CycleCount,count(quantidade_contada=-1)),(CycleCount,count(descricao="private"))):
            with self.subTest(model=model.__name__):
                with self.assertRaises(ValidationError):
                    model(**payload)

    def test_concurrent_picks_and_dispatch(self):
        self.store.location(Location(**location()))
        self.receive()
        def reserve(code):
            try:
                return self.pick(codigo=code,quantidade=80)
            except WarehouseConflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            r=list(pool.map(reserve,["DEMO-P1","DEMO-P2"]))
        valid=[x for x in r if x]
        self.assertEqual(len(valid),1)
        code=valid[0]["codigo"]
        e=Transition(**event(codigo=code))
        with ThreadPoolExecutor(max_workers=2) as pool:
            first,second=list(pool.map(self.store.transition,[e,e]))
        self.assertEqual(first,second)
        self.assertEqual(self.store.trace("DEMO-L1")["lote"]["saldo"],20)

    def test_foreign_database_and_context_preservation(self):
        paths={k:self.folder/(k+".sqlite") for k in ("inventory","purchase","pcp")}
        inv=InventoryStore(paths["inventory"])
        inv.create(MaterialCreate(codigo="DEMO-MAT",unidade="UN",estoque_minimo=10))
        inv.move(StockMovement(codigo="DEMO-MAT",tipo="entrada",quantidade=5,operacao_id=uuid4().hex))
        class EmptyOrders:
            def list_orders(self): return []
        PurchaseStore(paths["purchase"]).create(PurchaseCreate(codigo="DEMO-SC",material="DEMO-MAT",quantidade=5,solicitante_demo="DEMO-SOL"),inv,EmptyOrders())
        pcp=ProductionStore(paths["pcp"])
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        env={"QUALITYRPA_INVENTORY_PATH":str(paths["inventory"]),"QUALITYRPA_PURCHASING_PATH":str(paths["purchase"]),
             "QUALITYRPA_PRODUCTION_PLAN_PATH":str(paths["pcp"]),"QUALITYRPA_WAREHOUSE_PATH":str(self.path)}
        before={k:v.read_bytes() for k,v in paths.items()}
        with self.assertRaises(sqlite3.DatabaseError):
            WarehouseStore(paths["inventory"])
        result=context("DEMO-MAT","DEMO-SC","DEMO-OP1",environ=env)
        self.assertEqual(result["estoque"]["dados"]["disponivel"],5)
        self.assertEqual(result["compras"]["dados"]["quantidade_solicitada"],5)
        self.assertEqual(result["pcp"]["dados"]["demanda_bruta"],200)
        self.assertFalse(result["leitura_atomica_global"])
        self.assertFalse(context("DEMO-OTHER","DEMO-SC","DEMO-OP1",environ=env)["compras"]["dados"]["encontrado"])
        self.assertEqual(before,{k:v.read_bytes() for k,v in paths.items()})
        env["QUALITYRPA_WAREHOUSE_PATH"]=str(paths["inventory"])
        self.assertEqual(context("DEMO-MAT",environ=env)["estoque"]["status"],"colisao_de_caminho")
        self.assertEqual(context("DEMO-MAT",environ={})["estoque"]["status"],"nao_configurada")

    def test_fefo_requires_expiry_and_capacity_freed_after_dispatch(self):
        self.store.location(Location(**location(capacidade=100)))
        self.receive(validade=None)
        with self.assertRaises(WarehouseConflict):
            self.pick(politica="FEFO")
        self.pick(quantidade=100)
        self.event()
        self.receive(codigo="DEMO-L2",quantidade=100)
        self.assertEqual(self.store.overview()["enderecos"][0]["ocupado"],100)
