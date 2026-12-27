import os
import unittest
from unittest.mock import patch
from fastapi.testclient import TestClient
from app.main import app


class MaterialHTTPTests(unittest.TestCase):
    def setUp(self):
        self.key = "synthetic-" + "x" * 40
        self.env = patch.dict(os.environ, {
            "QUALITYRPA_INTEGRATION_KEY": self.key,
            "QUALITYRPA_ALLOWED_HOSTS": "127.0.0.1,localhost"})
        self.env.start()
        self.addCleanup(self.env.stop)
        self.client = TestClient(app, base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.payload = {"materiais":[{"codigo":"DEMO-FILTRO","estoque_fisico":12,
            "reservado":2,"recebimentos_previstos":4,"demanda_planejada":15,
            "estoque_minimo":3}]}

    def post(self, **kwargs):
        return self.client.post("/api/v3/materiais/planejar", json=self.payload, **kwargs)

    def test_authenticated_read_only_plan(self):
        r = self.post(headers={"X-API-Key":self.key})
        self.assertEqual(r.status_code, 200)
        self.assertEqual(r.json()["materiais"][0]["reposicao_sugerida"], 4)
        self.assertFalse(r.json()["acao_autorizada"])
        self.assertEqual(r.headers["cache-control"], "no-store")

    def test_missing_wrong_and_unconfigured_credentials(self):
        self.assertEqual(self.post().status_code, 401)
        self.assertEqual(self.post(headers={"X-API-Key":"wrong"}).status_code, 401)
        with patch.dict(os.environ, {"QUALITYRPA_INTEGRATION_KEY":""}):
            self.assertEqual(self.post().status_code, 503)

    def test_invalid_does_not_echo(self):
        self.payload["materiais"][0]["codigo"] = "private-invalid-input"
        r = self.post(headers={"X-API-Key":self.key})
        self.assertEqual(r.status_code, 422)
        self.assertNotIn("private-invalid-input",r.text)

    def test_dashboard_and_navigation(self):
        r = self.client.get("/materiais")
        self.assertEqual(r.status_code,200)
        self.assertIn("Planejamento de materiais",r.text)
        self.assertIn("/api/v3/materiais/planejar",r.text)
        self.assertIn("default-src 'none'",r.headers["content-security-policy"])
        self.assertEqual(r.headers["cache-control"],"no-store")
        self.assertIn('href="/materiais"',self.client.get("/dashboard").text)
