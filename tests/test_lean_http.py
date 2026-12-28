import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from test_lean import study,event


class LeanHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"lean.sqlite"
        self.stock=Path(tmp.name)/"stock.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_LEAN_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
                                   "QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/lean"

    def post(self,path,d):
        return self.client.post(self.root+path,json=d,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_auth_disabled_alias(self):
        for p in ("/estudos","/detalhes?codigo=DEMO-L1","/indicadores?data_referencia=2027-01-01"):
            self.assertEqual(self.client.get(self.root+p).status_code,401)
        for p,d in (("/estudos",study()),("/eventos",event(resultado_declarado=75))):
            self.assertEqual(self.client.post(self.root+p,json=d).status_code,401)
            self.assertEqual(self.client.post(self.root+p,json=d,headers={"X-API-Key":"wrong"}).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_LEAN_PATH":""}):
            self.assertEqual(self.get("/estudos").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_LEAN_PATH":str(self.stock)}):
            self.assertEqual(self.get("/estudos").status_code,503)
            self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=self.headers).status_code,503)
        self.assertFalse(self.stock.exists())
        self.assertFalse(self.path.exists())

    def test_lifecycle_metrics_and_no_external_effect(self):
        for i,t in enumerate(("kaizen","spaghetti","smed","kanban","trabalho_padronizado")):
            r=self.post("/estudos",study(t,codigo=f"DEMO-L{i+1}"))
            self.assertEqual(r.status_code,201,r.text)
            self.assertFalse(r.json()["acao_autorizada"])
            self.assertFalse(r.json()["padrao_operacional_autorizado"])
        e=event(resultado_declarado=75)
        first=self.post("/eventos",e)
        self.assertEqual(first.status_code,201)
        self.assertEqual(first.content,self.post("/eventos",e).content)
        self.assertEqual(self.post("/eventos",event("aprovar","em_revisao")).status_code,409)
        done=self.post("/eventos",event("aprovar","em_revisao","DEMO-REV"))
        self.assertEqual(done.status_code,201)
        self.assertTrue(done.json()["evento"]["meta_atingida"])
        self.assertFalse(done.json()["estoque_movimentado"])
        self.assertFalse(done.json()["maquina_liberada"])
        self.assertFalse(done.json()["medicao_verificada"])
        self.assertEqual(len(self.get("/detalhes?codigo=DEMO-L1").json()["eventos"]),2)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-01-01").json()["estudos_lean"],5)
        before=self.path.read_bytes()
        executive=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-01",headers=self.headers)
        self.assertEqual(executive.status_code,200)
        self.assertEqual(executive.json()["modulos"]["lean"]["indicadores"]["kaizens_meta_atingida_pct"],100)
        self.assertEqual(before,self.path.read_bytes())
        self.assertFalse(self.stock.exists())

    def test_validation_and_dashboard(self):
        r=self.post("/estudos",study(codigo="private-test"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-test",r.text)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-MISSING").status_code,404)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-02-30").status_code,422)
        p=self.client.get("/lean")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Oito desperdícios","Kaizen","Spaghetti","SMED","Kanban","Trabalho padronizado","Gestão visual"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp"):
            self.assertIn('/lean',self.client.get(url).text)
