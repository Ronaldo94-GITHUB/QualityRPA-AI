import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class WorkOrderHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder=Path(self.tmp.name)
        self.paths={name:str(folder/file) for name,file in [
            ("QUALITYRPA_ASSETS_PATH","assets.sqlite"),("QUALITYRPA_INVENTORY_PATH","inventory.sqlite"),
            ("QUALITYRPA_WORK_ORDERS_PATH","orders.sqlite")]}
        self.key="synthetic-"+"x"*40
        self.env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":self.key,
                                       "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.root="/api/v3/os"
        self.asset={"codigo":"DEMO-M1","categoria":"maquina","setor":"DEMO-PRODUCAO","localizacao":"DEMO-LINHA-1","criticidade":"alta"}
        self.plan={"codigo":"DEMO-PM-1","equipamento":"DEMO-M1","tipo":"troca_filtro","periodicidade_dias":30,
                   "primeiro_vencimento":"2026-12-27","duracao_minutos":45,"materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}]}
        self.order={"codigo":"DEMO-OS-P1","equipamento":"DEMO-M1","tipo":"preventiva","plano":"DEMO-PM-1","ciclo":"2026-12-27"}
        self.event={"operacao_id":uuid4().hex,"codigo":"DEMO-OS-P1","estado_esperado":"aberta",
                    "acao":"aprovar","responsavel_demo":"DEMO-REVISOR","confirma_simulacao":True}

    def post(self,path,data):
        return self.client.post(path,json=data,headers=self.headers)

    def get(self,path):
        return self.client.get(path,headers=self.headers)

    def seed(self):
        self.assertEqual(self.post("/api/v3/ativos",self.asset).status_code,201)
        self.assertEqual(self.post("/api/v3/ativos/planos",self.plan).status_code,201)
        self.assertEqual(self.post("/api/v3/estoque/materiais",{"codigo":"DEMO-FILTRO","unidade":"UN","estoque_minimo":3}).status_code,201)
        self.assertEqual(self.post("/api/v3/estoque/movimentos",{"operacao_id":uuid4().hex,"codigo":"DEMO-FILTRO",
                         "tipo":"entrada","quantidade":8}).status_code,201)

    def test_auth_config_and_path_collision(self):
        self.assertEqual(self.client.get(self.root).status_code,401)
        self.assertEqual(self.client.post(self.root,json=self.order).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_WORK_ORDERS_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_WORK_ORDERS_PATH":""}):
            self.assertEqual(self.get(self.root).status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_WORK_ORDERS_PATH":self.paths["QUALITYRPA_ASSETS_PATH"]}):
            self.assertEqual(self.get(self.root).status_code,503)
            self.assertEqual(self.get("/api/v3/ativos").status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_ASSETS_PATH"]).exists())

    def test_preventive_lifecycle_and_read_only_dependencies(self):
        self.seed()
        before_assets=self.get("/api/v3/ativos/planos").json()
        before_stock=self.get("/api/v3/estoque/materiais").json()
        before_movements=self.get("/api/v3/estoque/movimentos").json()
        opening=self.post(self.root,self.order)
        self.assertEqual(opening.status_code,201)
        self.assertFalse(opening.json()["execucao_operacional"])
        self.assertEqual(self.post(self.root,self.order).json(),opening.json())
        self.assertEqual(self.post(self.root,{**self.order,"codigo":"DEMO-OS-P2"}).status_code,409)
        materials=self.get(self.root+"/materiais").json()
        self.assertEqual(materials["necessidades"][0]["saldo_simulado"],3)
        self.assertFalse(materials["reservas_reais_criadas"])
        invalid=self.post(self.root+"/transicoes",{**self.event,"acao":"concluir"})
        self.assertEqual(invalid.status_code,409)
        first=self.post(self.root+"/transicoes",self.event)
        self.assertEqual(first.status_code,201)
        self.assertFalse(first.json()["acao_autorizada"])
        self.assertEqual(self.post(self.root+"/transicoes",self.event).json(),first.json())
        for expected,action in [("aprovada","iniciar"),("em_atendimento","concluir")]:
            self.assertEqual(self.post(self.root+"/transicoes",{**self.event,"operacao_id":uuid4().hex,
                "estado_esperado":expected,"acao":action}).status_code,201)
        self.assertEqual(self.get(self.root+"?status=concluida").json()["ordens"][0]["codigo"],self.order["codigo"])
        self.assertEqual(len(self.get(self.root+"/historico").json()["eventos"]),3)
        self.assertEqual(self.get("/api/v3/ativos/planos").json(),before_assets)
        self.assertEqual(self.get("/api/v3/estoque/materiais").json(),before_stock)
        self.assertEqual(self.get("/api/v3/estoque/movimentos").json(),before_movements)

    def test_invalid_and_missing(self):
        response=self.post(self.root,{**self.order,"equipamento":"private-invalid"})
        self.assertEqual(response.status_code,422)
        self.assertNotIn("private-invalid",response.text)
        self.assertEqual(self.post(self.root,self.order).status_code,404)
        self.assertEqual(self.post(self.root+"/transicoes",self.event).status_code,404)
        self.assertEqual(self.post(self.root+"/transicoes",{**self.event,"confirma_simulacao":False}).status_code,422)
        self.assertEqual(self.get(self.root+"/historico?before=999999999999999999999").status_code,422)

    def test_dashboard_headers(self):
        page=self.client.get("/ordens-servico")
        self.assertEqual(page.status_code,200)
        self.assertIn("Ordens de serviço",page.text)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn('href="/ordens-servico"',self.client.get("/dashboard").text)
        self.assertIn('href="/ordens-servico"',self.client.get("/ativos").text)
