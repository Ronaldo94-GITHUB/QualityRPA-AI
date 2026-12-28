import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError

from app.inventory import InventoryStore, MaterialCreate, StockMovement
from app.purchasing import (PurchaseStore, PurchaseCreate, SupplierCreate, QuoteCreate,
    PurchaseTransition, PurchaseConflict, PurchaseMissing, shortage_snapshot)


class Orders:
    def list_orders(self):
        return [{"codigo":"DEMO-OS-1","status":"aberta","prioridade":"alta",
                 "prazo":"2026-12-27","materiais":[{"codigo":"DEMO-FILTRO","quantidade":9}]}]


class PurchasingTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"purchase.sqlite"
        self.store=PurchaseStore(self.path)
        self.inventory=InventoryStore(Path(self.tmp.name)/"inventory.sqlite")
        self.inventory.create(MaterialCreate(codigo="DEMO-FILTRO",unidade="UN",estoque_minimo=5))
        self.inventory.move(StockMovement(operacao_id=uuid4().hex,codigo="DEMO-FILTRO",tipo="entrada",quantidade=3))
        self.orders=Orders()
        self.request=PurchaseCreate(codigo="DEMO-SC-1",material="DEMO-FILTRO",quantidade=6,solicitante_demo="DEMO-SOLICITANTE")

    def create(self):
        return self.store.create(self.request,self.inventory,self.orders)

    def quotes(self):
        for i,price,freight in [(1,1000,250),(2,950,800)]:
            supplier=f"DEMO-FORN-{i}"
            self.store.supplier(SupplierCreate(codigo=supplier,categoria="geral"))
            self.store.quote(QuoteCreate(solicitacao=self.request.codigo,fornecedor=supplier,
                preco_unitario_centavos=price,frete_centavos=freight,prazo_dias=i))

    def event(self, expected="aberta", action="aprovar", **kwargs):
        return PurchaseTransition(**{"operacao_id":uuid4().hex,"codigo":self.request.codigo,
            "estado_esperado":expected,"acao":action,"responsavel_demo":"DEMO-REVISOR",
            "confirma_simulacao":True,**kwargs})

    def test_shortage_and_non_registered(self):
        initial=shortage_snapshot(self.inventory.list_materials(),self.orders.list_orders(),[])
        self.assertEqual(initial[0]["quantidade_sugerida"],6)
        self.assertEqual(initial[0]["falta"],6)
        absent=shortage_snapshot([],self.orders.list_orders(),[])
        self.assertEqual(absent[0]["falta"],9)
        self.assertFalse(absent[0]["cadastrado"])
        self.assertEqual(absent[0]["quantidade_sugerida"],0)
        self.create()
        active=shortage_snapshot(self.inventory.list_materials(),self.orders.list_orders(),self.store.list_requests())
        self.assertEqual(active[0]["quantidade_sugerida"],0)
        self.assertEqual(active[0]["solicitacao_ativa"],self.request.codigo)

    def test_request_idempotency_bounds(self):
        for fields,error in [({"quantidade":7},PurchaseConflict),({"material":"DEMO-UNKNOWN"},PurchaseMissing)]:
            with self.assertRaises(error):
                self.store.create(self.request.model_copy(update=fields),self.inventory,self.orders)
        first=self.create()
        self.assertEqual(self.create(),first)
        with self.assertRaises(PurchaseConflict):
            self.store.create(self.request.model_copy(update={"codigo":"DEMO-SC-2"}),self.inventory,self.orders)
        with self.assertRaises(PurchaseConflict):
            self.store.create(self.request.model_copy(update={"quantidade":5}),self.inventory,self.orders)

    def test_lifecycle_preserves_inventory(self):
        before=self.inventory.list_materials()
        movements=self.inventory.list_movements()
        self.create()
        self.quotes()
        quotes=self.store.quotes(self.request.codigo)
        self.assertEqual([q["total_centavos"] for q in quotes],[6250,6500])
        self.assertEqual(quotes[0]["fornecedor"],"DEMO-FORN-1")
        event=self.event(fornecedor="DEMO-FORN-2")
        first=self.store.transition(event)
        self.assertEqual(first["estado_novo"],"aprovada")
        self.assertEqual(self.store.transition(event),first)
        with self.assertRaises(PurchaseConflict):
            self.store.transition(event.model_copy(update={"fornecedor":"DEMO-FORN-1"}))
        with self.assertRaises(PurchaseConflict):
            self.store.transition(self.event("aprovada","receber",quantidade_recebida=5))
        receipt=self.event("aprovada","receber",quantidade_recebida=6)
        result=self.store.transition(receipt)
        self.assertEqual(result["estado_novo"],"recebida")
        reopened=PurchaseStore(self.path)
        self.assertEqual(reopened.transition(receipt),result)
        closed=reopened.list_requests("recebida")[0]
        self.assertEqual((closed["total_centavos"],closed["quantidade_recebida"]),(6500,6))
        self.assertEqual(reopened.history(limit=1)["proxima_pagina"],2)
        self.assertEqual(len(reopened.history(before=2)["eventos"]),1)
        self.assertEqual(self.inventory.list_materials(),before)
        self.assertEqual(self.inventory.list_movements(),movements)
        self.assertEqual(shortage_snapshot(before,self.orders.list_orders(),reopened.list_requests())[0]["falta"],6)

    def test_no_approval_without_two_quotes_and_distinct_reviewer(self):
        self.create()
        with self.assertRaises(PurchaseConflict):
            self.store.transition(self.event(fornecedor="DEMO-FORN-1"))
        self.store.supplier(SupplierCreate(codigo="DEMO-FORN-1",categoria="geral"))
        quote=QuoteCreate(solicitacao=self.request.codigo,fornecedor="DEMO-FORN-1",
                         preco_unitario_centavos=100,frete_centavos=0,prazo_dias=2)
        first=self.store.quote(quote)
        self.assertEqual(self.store.quote(quote),first)
        with self.assertRaises(PurchaseConflict):
            self.store.quote(quote.model_copy(update={"prazo_dias":3}))
        with self.assertRaises(PurchaseConflict):
            self.store.transition(self.event(fornecedor="DEMO-FORN-1"))
        self.store.supplier(SupplierCreate(codigo="DEMO-FORN-2",categoria="geral"))
        self.store.quote(quote.model_copy(update={"fornecedor":"DEMO-FORN-2"}))
        with self.assertRaises(PurchaseConflict):
            self.store.transition(self.event(fornecedor="DEMO-FORN-1",responsavel_demo=self.request.solicitante_demo))
        self.assertEqual(self.store.list_requests()[0]["status"],"aberta")

    def test_reject_cancel_and_invalid_transition(self):
        for action,new in [("rejeitar","rejeitada"),("cancelar","cancelada")]:
            with self.subTest(action=action):
                self.request=self.request.model_copy(update={"codigo":"DEMO-SC-"+action.upper()})
                self.create()
                result=self.store.transition(self.event(action=action))
                self.assertEqual(result["estado_novo"],new)
                with self.assertRaises(PurchaseConflict):
                    self.store.transition(self.event(action=action))

    def test_race_one_active_request(self):
        def attempt(i):
            try:
                self.store.create(self.request.model_copy(update={"codigo":f"DEMO-SC-{i}"}),self.inventory,self.orders)
                return True
            except PurchaseConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,[1,2])),1)

    def test_race_approval_or_cancel(self):
        self.create()
        self.quotes()
        def attempt(data):
            try:
                self.store.transition(data)
                return True
            except PurchaseConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,[self.event(fornecedor="DEMO-FORN-1"),self.event(action="cancelar")])),1)
        self.assertEqual(len(self.store.history()["eventos"]),1)

    def test_schema_validation_and_foreign_database(self):
        with self.assertRaises(sqlite3.DatabaseError):
            PurchaseStore(self.inventory.path)
        for fields in [{"quantidade":True},{"codigo":"real-data"},{"quantidade":0},{"extra":"secret"}]:
            with self.subTest(fields=fields),self.assertRaises(ValidationError):
                PurchaseCreate.model_validate({**self.request.model_dump(),**fields})
        for fields in [{"confirma_simulacao":False},{"fornecedor":None},{"quantidade_recebida":1}]:
            valid=self.event(fornecedor="DEMO-FORN-1")
            with self.subTest(fields=fields),self.assertRaises(ValidationError):
                PurchaseTransition.model_validate({**valid.model_dump(),**fields})

    def test_supplier_conflict_and_quote_after_approval(self):
        self.create()
        self.quotes()
        with self.assertRaises(PurchaseConflict):
            self.store.supplier(SupplierCreate(codigo="DEMO-FORN-1",categoria="pecas"))
        self.store.transition(self.event(fornecedor="DEMO-FORN-1"))
        self.store.supplier(SupplierCreate(codigo="DEMO-FORN-3",categoria="geral"))
        with self.assertRaises(PurchaseConflict):
            self.store.quote(QuoteCreate(solicitacao=self.request.codigo,fornecedor="DEMO-FORN-3",
                preco_unitario_centavos=500,frete_centavos=0,prazo_dias=1))
