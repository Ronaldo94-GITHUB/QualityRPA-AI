import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class InventoryHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "inventory.sqlite"
        self.key = "synthetic-" + "x" * 40
        self.env = patch.dict(os.environ, {
            "QUALITYRPA_INTEGRATION_KEY": self.key,
            "QUALITYRPA_ALLOWED_HOSTS": "127.0.0.1,localhost",
            "QUALITYRPA_INVENTORY_PATH": str(self.db)})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = TestClient(app, base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers = {"X-API-Key": self.key}
        self.root = "/api/v3/estoque"
        self.material = {"codigo":"DEMO-FILTRO","unidade":"UN","estoque_minimo":3}

    def create(self):
        return self.client.post(self.root+"/materiais", json=self.material, headers=self.headers)

    def test_no_key_no_database_and_disabled(self):
        for path in ("/materiais", "/movimentos"):
            self.assertEqual(self.client.get(self.root+path).status_code,401)
        self.assertEqual(self.client.post(self.root+"/materiais",json=self.material).status_code,401)
        self.assertFalse(self.db.exists())
        with patch.dict(os.environ, {"QUALITYRPA_INVENTORY_PATH":""}):
            self.assertEqual(self.client.get(self.root+"/materiais",headers=self.headers).status_code,503)
        self.assertFalse(self.db.exists())

    def test_lifecycle_and_replay(self):
        self.assertEqual(self.create().status_code,201)
        event = {"operacao_id":uuid4().hex,"codigo":"DEMO-FILTRO","tipo":"entrada","quantidade":12}
        first = self.client.post(self.root+"/movimentos",json=event,headers=self.headers)
        self.assertEqual(first.status_code,201)
        self.assertFalse(first.json()["acao_autorizada"])
        self.assertEqual(self.client.post(self.root+"/movimentos",json=event,headers=self.headers).json(),first.json())
        event["quantidade"] = 13
        self.assertEqual(self.client.post(self.root+"/movimentos",json=event,headers=self.headers).status_code,409)
        event.update(operacao_id=uuid4().hex,tipo="reserva",quantidade=2)
        self.assertEqual(self.client.post(self.root+"/movimentos",json=event,headers=self.headers).status_code,201)
        stock = self.client.get(self.root+"/materiais",headers=self.headers)
        self.assertEqual(stock.status_code,200)
        self.assertEqual(stock.json()["materiais"][0]["disponivel"],10)
        self.assertEqual(stock.headers["cache-control"],"no-store")
        history = self.client.get(self.root+"/movimentos?limit=1",headers=self.headers).json()
        self.assertEqual(len(history["movimentos"]),1)
        self.assertIsNotNone(history["proxima_pagina"])

    def test_invalid_and_insufficient(self):
        self.assertEqual(self.create().status_code,201)
        event = {"operacao_id":uuid4().hex,"codigo":"DEMO-FILTRO","tipo":"saida","quantidade":1}
        self.assertEqual(self.client.post(self.root+"/movimentos",json=event,headers=self.headers).status_code,409)
        event["codigo"]="DEMO-MISSING"
        self.assertEqual(self.client.post(self.root+"/movimentos",json=event,headers=self.headers).status_code,404)
        event["codigo"]="private-invalid"
        response = self.client.post(self.root+"/movimentos",json=event,headers=self.headers)
        self.assertEqual(response.status_code,422)
        self.assertNotIn("private-invalid",response.text)
        self.assertEqual(self.client.get(self.root+"/movimentos?before=999999999999999999999999",headers=self.headers).status_code,422)

    def test_dashboard_headers(self):
        page = self.client.get("/estoque")
        self.assertEqual(page.status_code,200)
        self.assertIn("Estoque e almoxarifado",page.text)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn('href="/estoque"',self.client.get("/dashboard").text)
