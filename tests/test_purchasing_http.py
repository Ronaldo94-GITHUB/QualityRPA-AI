import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class PurchasingHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder=Path(self.tmp.name)
        self.paths={name:str(folder/file) for name,file in [
            ("QUALITYRPA_INVENTORY_PATH","inventory.sqlite"),("QUALITYRPA_WORK_ORDERS_PATH","orders.sqlite"),
            ("QUALITYRPA_PURCHASING_PATH","purchases.sqlite")]}
        self.key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":self.key,
                                       "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost"})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.root="/api/v3/compras"
        self.request={"codigo":"DEMO-SC-1","material":"DEMO-FILTRO","quantidade":3,"solicitante_demo":"DEMO-SOLICITANTE"}

    def post(self,path,data):
        return self.client.post(path,json=data,headers=self.headers)

    def get(self,path):
        return self.client.get(path,headers=self.headers)

    def seed(self):
        self.assertEqual(self.post("/api/v3/estoque/materiais",
            {"codigo":"DEMO-FILTRO","unidade":"UN","estoque_minimo":3}).status_code,201)

    def test_auth_disabled_and_path_collision(self):
        for route in ["","/necessidades","/fornecedores","/historico","/cotacoes?codigo=DEMO-SC-1"]:
            self.assertEqual(self.client.get(self.root+route).status_code,401)
        self.assertEqual(self.client.post(self.root,json=self.request).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_PURCHASING_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_PURCHASING_PATH":""}):
            self.assertEqual(self.get(self.root).status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_PURCHASING_PATH":self.paths["QUALITYRPA_INVENTORY_PATH"]}):
            self.assertEqual(self.get(self.root).status_code,503)
            self.assertEqual(self.get("/api/v3/estoque/materiais").status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_INVENTORY_PATH"]).exists())

    def test_lifecycle_read_only_stock_and_orders(self):
        self.seed()
        stock=self.get("/api/v3/estoque/materiais").json()
        movements=self.get("/api/v3/estoque/movimentos").json()
        orders=self.get("/api/v3/os").json()
        self.assertEqual(self.get(self.root+"/necessidades").json()["necessidades"][0]["quantidade_sugerida"],3)
        res=self.post(self.root,self.request)
        self.assertEqual(res.status_code,201)
        self.assertEqual(res.json()["solicitacao"]["status"],"aberta")
        self.assertEqual(self.post(self.root,self.request).json(),res.json())
        self.assertEqual(self.post(self.root,{**self.request,"codigo":"DEMO-SC-2"}).status_code,409)
        for i in [1,2]:
            supplier=f"DEMO-FORN-{i}"
            self.assertEqual(self.post(self.root+"/fornecedores",{"codigo":supplier,"categoria":"geral"}).status_code,201)
            self.assertEqual(self.post(self.root+"/cotacoes",{"solicitacao":"DEMO-SC-1","fornecedor":supplier,
                "preco_unitario_centavos":i*100,"frete_centavos":50,"prazo_dias":3}).status_code,201)
        self.assertEqual(self.get(self.root+"/cotacoes?codigo=DEMO-SC-1").json()["cotacoes"][0]["total_centavos"],350)
        ev={"operacao_id":uuid4().hex,"codigo":"DEMO-SC-1","estado_esperado":"aberta",
            "acao":"aprovar","responsavel_demo":"DEMO-REVISOR","confirma_simulacao":True,"fornecedor":"DEMO-FORN-1"}
        approved=self.post(self.root+"/transicoes",ev)
        self.assertEqual(approved.status_code,201)
        self.assertEqual(self.post(self.root+"/transicoes",ev).json(),approved.json())
        receipt=self.post(self.root+"/transicoes",{**ev,"operacao_id":uuid4().hex,"estado_esperado":"aprovada",
                          "acao":"receber","fornecedor":None,"quantidade_recebida":3})
        self.assertEqual(receipt.status_code,201)
        for flag in ["compra_real","pagamento_real","movimentacao_estoque","acao_autorizada"]:
            self.assertFalse(receipt.json()[flag])
        self.assertEqual(len(self.get(self.root+"?status=recebida").json()["solicitacoes"]),1)
        self.assertEqual(len(self.get(self.root+"/historico").json()["eventos"]),2)
        self.assertEqual(self.get("/api/v3/estoque/materiais").json(),stock)
        self.assertEqual(self.get("/api/v3/estoque/movimentos").json(),movements)
        self.assertEqual(self.get("/api/v3/os").json(),orders)

    def test_invalid_and_missing(self):
        invalid=self.post(self.root,{**self.request,"material":"private-invalid"})
        self.assertEqual(invalid.status_code,422)
        self.assertNotIn("private-invalid",invalid.text)
        self.assertEqual(self.post(self.root,self.request).status_code,404)
        self.assertEqual(self.get(self.root+"/cotacoes?codigo=DEMO-NOT-FOUND").status_code,404)
        self.assertEqual(self.get(self.root+"/historico?before=999999999999999999999").status_code,422)

    def test_dashboard_headers_and_links(self):
        page=self.client.get("/compras")
        self.assertEqual(page.status_code,200)
        self.assertIn("Compras e suprimentos",page.text)
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        for path in ["/dashboard","/estoque","/ordens-servico"]:
            self.assertIn('href="/compras"',self.client.get(path).text)
