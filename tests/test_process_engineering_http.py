import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from test_process_engineering import design,event


class EngineeringHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.paths={"QUALITYRPA_ENGINEERING_PATH":str(folder/"engineering.sqlite"),
                    "QUALITYRPA_PROJECTS_PATH":str(folder/"projects.sqlite")}
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/engenharia-processos"

    def get(self,path=""):
        return self.client.get(self.root+path,headers=self.headers)

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def test_auth_preview_and_collision(self):
        for suffix in ("","/detalhes?codigo=DEMO-MAPA&revisao=1","/historico?codigo=DEMO-MAPA","/indicadores"):
            self.assertEqual(self.client.get(self.root+suffix).status_code,401)
            self.assertEqual(self.client.get(self.root+suffix,headers={"X-API-Key":"incorrect"}).status_code,401)
        for suffix,data in (("",design()),("/simular",design()),("/decisoes",event())):
            self.assertEqual(self.client.post(self.root+suffix,json=data).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_ENGINEERING_PATH":""}):
            self.assertEqual(self.get().status_code,503)
            self.assertEqual(self.post("/simular",design()).status_code,200)
        self.assertFalse(Path(self.paths["QUALITYRPA_ENGINEERING_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_ENGINEERING_PATH":self.paths["QUALITYRPA_PROJECTS_PATH"]}):
            self.assertEqual(self.post("",design()).status_code,503)
            self.assertEqual(self.client.get("/api/v3/projetos",headers=self.headers).status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_PROJECTS_PATH"]).exists())

    def test_http_review_and_read_only_executive(self):
        preview=self.post("/simular",design())
        self.assertEqual(preview.status_code,200)
        self.assertFalse(Path(self.paths["QUALITYRPA_ENGINEERING_PATH"]).exists())
        created=self.post("",design())
        self.assertEqual(created.status_code,201)
        self.assertEqual(created.json()["mapa"]["analise"],preview.json()["analise"])
        sent=event()
        first=self.post("/decisoes",sent)
        self.assertEqual(first.status_code,201)
        self.assertEqual(first.content,self.post("/decisoes",sent).content)
        self.assertEqual(self.post("/decisoes",event("aprovar","em_revisao","DEMO-OPERADOR")).status_code,409)
        r=self.post("/decisoes",event("aprovar","em_revisao","DEMO-REV"))
        self.assertEqual(r.status_code,201)
        self.assertFalse(r.json()["execucao_operacional"])
        self.assertFalse(r.json()["acao_autorizada"])
        self.assertFalse(r.json()["identidades_verificadas"])
        r=self.get("/detalhes?codigo=DEMO-MAPA&revisao=1")
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["mapa"]["status"],"aprovado")
        self.assertEqual(len(self.get("/historico?codigo=DEMO-MAPA").json()["eventos"]),2)
        self.assertEqual(self.get("/indicadores").json()["mapas_aprovados"],1)
        path=Path(self.paths["QUALITYRPA_ENGINEERING_PATH"])
        before=path.read_bytes()
        report=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-02",headers=self.headers)
        self.assertEqual(report.status_code,200)
        module=report.json()["modulos"]["engenharia"]
        self.assertEqual(module["status"],"disponivel")
        self.assertEqual(module["indicadores"]["mapas_aprovados"],1)
        self.assertEqual(before,path.read_bytes())
        self.assertFalse(Path(self.paths["QUALITYRPA_PROJECTS_PATH"]).exists())

    def test_validation_and_dashboard(self):
        bad=self.post("/simular",design(codigo="private-not-demo"))
        self.assertEqual(bad.status_code,422)
        self.assertNotIn("private-not-demo",bad.text)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE&revisao=1").status_code,404)
        self.assertEqual(self.get("/historico?codigo=DEMO-NONE").status_code,404)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE&revisao=99").status_code,422)
        p=self.client.get("/engenharia-processos")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for token in ("SIPOC","AS-IS","TO-BE","VSM","Takt","Revisão técnica"):
            self.assertIn(token,p.text)
        for token in ("localStorage","innerHTML","sessionStorage"):
            self.assertNotIn(token,p.text)
        for url in ("/dashboard","/gestao-empresarial","/projetos-melhoria"):
            self.assertIn("/engenharia-processos",self.client.get(url).text)
