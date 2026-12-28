import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class MaintenanceHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db=Path(self.tmp.name)/"inventory.sqlite"
        self.key="synthetic-"+"x"*40
        self.env=patch.dict(os.environ,{"QUALITYRPA_INTEGRATION_KEY":self.key,
            "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost",
            "QUALITYRPA_INVENTORY_PATH":str(self.db)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.url="/api/v3/pcm/programar"
        self.payload={"data_referencia":"2026-12-27","horizonte_dias":7,"tarefas":[
            {"codigo":"DEMO-PM-1","equipamento":"DEMO-M1","tipo":"troca_filtro",
             "prioridade":"alta","vencimento":"2026-12-27","duracao_minutos":60,
             "materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}]}]}

    def test_auth_disabled_without_database(self):
        self.assertEqual(self.client.post(self.url,json=self.payload).status_code,401)
        self.assertFalse(self.db.exists())
        with patch.dict(os.environ,{"QUALITYRPA_INVENTORY_PATH":""}):
            self.assertEqual(self.client.post(self.url,json=self.payload,headers=self.headers).status_code,503)
        self.assertFalse(self.db.exists())

    def test_stock_read_only_across_repeated_requests(self):
        base="/api/v3/estoque"
        item={"codigo":"DEMO-FILTRO","unidade":"UN","estoque_minimo":3}
        self.assertEqual(self.client.post(base+"/materiais",json=item,headers=self.headers).status_code,201)
        event={"operacao_id":uuid4().hex,"codigo":"DEMO-FILTRO","tipo":"entrada","quantidade":8}
        self.assertEqual(self.client.post(base+"/movimentos",json=event,headers=self.headers).status_code,201)
        before=self.client.get(base+"/materiais",headers=self.headers).json()
        history=self.client.get(base+"/movimentos",headers=self.headers).json()
        for _ in range(2):
            response=self.client.post(self.url,json=self.payload,headers=self.headers)
            self.assertEqual(response.status_code,200)
            self.assertEqual(response.headers["cache-control"],"no-store")
            self.assertEqual(response.json()["necessidades"][0]["saldo_simulado"],3)
            self.assertFalse(response.json()["reservas_reais_criadas"])
        self.assertEqual(self.client.get(base+"/materiais",headers=self.headers).json(),before)
        self.assertEqual(self.client.get(base+"/movimentos",headers=self.headers).json(),history)

    def test_invalid_input_redacted(self):
        self.payload["tarefas"][0]["equipamento"]="private-invalid"
        response=self.client.post(self.url,json=self.payload,headers=self.headers)
        self.assertEqual(response.status_code,422)
        self.assertNotIn("private-invalid",response.text)
        self.assertFalse(self.db.exists())

    def test_dashboard_security_and_navigation(self):
        page=self.client.get("/pcm")
        self.assertEqual(page.status_code,200)
        self.assertIn("Planejamento de manutenção",page.text)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn('href="/pcm"',self.client.get("/dashboard").text)
