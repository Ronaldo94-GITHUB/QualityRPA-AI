import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class AssetHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"assets.sqlite"
        self.inventory=Path(self.tmp.name)/"stock.sqlite"
        self.key="synthetic-"+"x"*40
        self.env=patch.dict(os.environ,{"QUALITYRPA_INTEGRATION_KEY":self.key,
            "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost",
            "QUALITYRPA_ASSETS_PATH":str(self.db),"QUALITYRPA_INVENTORY_PATH":str(self.inventory)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.root="/api/v3/ativos"
        self.asset={"codigo":"DEMO-M1","categoria":"maquina","setor":"DEMO-PRODUCAO","localizacao":"DEMO-LINHA-1","criticidade":"alta"}
        self.plan={"codigo":"DEMO-PM-1","equipamento":"DEMO-M1","tipo":"troca_filtro","periodicidade_dias":30,
                   "primeiro_vencimento":"2026-12-27","duracao_minutos":60,"materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}]}
        self.event={"operacao_id":uuid4().hex,"plano":"DEMO-PM-1","vencimento_esperado":"2026-12-27","data_conclusao":"2026-12-28"}
        self.window={"data_referencia":"2026-12-27","horizonte_dias":7}

    def post(self,path,payload):
        return self.client.post(self.root+path,json=payload,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_no_key_disabled_and_path_collision(self):
        self.assertEqual(self.client.get(self.root).status_code,401)
        self.assertEqual(self.client.post(self.root,json=self.asset).status_code,401)
        self.assertFalse(self.db.exists())
        with patch.dict(os.environ,{"QUALITYRPA_ASSETS_PATH":""}):
            self.assertEqual(self.get("").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_ASSETS_PATH":str(self.inventory)}):
            self.assertEqual(self.get("").status_code,503)
            self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=self.headers).status_code,503)
        self.assertFalse(self.db.exists())
        self.assertFalse(self.inventory.exists())

    def test_full_lifecycle_and_synthetic_schedule(self):
        self.assertEqual(self.post("",self.asset).status_code,201)
        self.assertEqual(self.post("/planos",self.plan).status_code,201)
        before=self.get("/planos").json()
        schedule=self.post("/programar",self.window)
        self.assertEqual(schedule.status_code,200)
        self.assertEqual(schedule.json()["tarefas_com_pendencia"],1)
        self.assertFalse(schedule.json()["reservas_reais_criadas"])
        self.assertEqual(self.get("/planos").json(),before)
        self.assertEqual(self.get("/conclusoes").json()["conclusoes"],[])
        response=self.post("/conclusoes",self.event)
        self.assertEqual(response.status_code,201)
        self.assertFalse(response.json()["acao_autorizada"])
        self.assertEqual(response.json()["conclusao"]["proximo_vencimento"],"2027-01-27")
        self.assertEqual(self.post("/conclusoes",self.event).json(),response.json())
        self.assertEqual(self.post("/conclusoes",{**self.event,"operacao_id":uuid4().hex}).status_code,409)
        self.assertEqual(self.post("/programar",self.window).json()["tarefas_no_escopo"],0)
        self.assertEqual(len(self.get("/conclusoes").json()["conclusoes"]),1)
        self.assertEqual(self.get("").headers["cache-control"],"no-store")

    def test_invalid_and_missing_plan(self):
        self.assertEqual(self.post("/planos",self.plan).status_code,404)
        self.assertEqual(self.post("/conclusoes",self.event).status_code,404)
        self.assertEqual(self.post("/programar",self.window).status_code,409)
        response=self.post("",{**self.asset,"localizacao":"private-invalid"})
        self.assertEqual(response.status_code,422)
        self.assertNotIn("private-invalid",response.text)
        self.assertEqual(self.get("/conclusoes?before=999999999999999999999").status_code,422)

    def test_dashboard_and_navigation(self):
        page=self.client.get("/ativos")
        self.assertEqual(page.status_code,200)
        self.assertIn("Equipamentos e ativos industriais",page.text)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn('href="/ativos"',self.client.get("/dashboard").text)
        self.assertIn('href="/ativos"',self.client.get("/pcm").text)
