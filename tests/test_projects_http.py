import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.projects import PHASES
from test_projects import plan, task, event


class ProjectHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.paths={"QUALITYRPA_PROJECTS_PATH":str(folder/"projects.sqlite"),
                    "QUALITYRPA_ADMIN_PATH":str(folder/"admin.sqlite")}
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        # Preserve the global pytest test-host configuration.
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/projetos"

    def get(self,path=""):
        return self.client.get(self.root+path,headers=self.headers)

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def test_auth_disabled_collision(self):
        for suffix in ("","/detalhes?codigo=DEMO-PROJ-1","/historico?codigo=DEMO-PROJ-1","/indicadores?data_referencia=2027-01-02"):
            self.assertEqual(self.client.get(self.root+suffix).status_code,401)
        for suffix,data in (("",plan()),("/tarefas",task("planejar",1)),("/transicoes",event("iniciar_projeto","planejado","planejar"))):
            self.assertEqual(self.client.post(self.root+suffix,json=data).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_PROJECTS_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_PROJECTS_PATH":""}):
            self.assertEqual(self.get().status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_PROJECTS_PATH":self.paths["QUALITYRPA_ADMIN_PATH"]}):
            self.assertEqual(self.get().status_code,503)
            r=self.client.get("/api/v3/administrativo/processos",headers=self.headers)
            self.assertEqual(r.status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_ADMIN_PATH"]).exists())

    def test_http_flow_and_executive_preservation(self):
        self.assertEqual(self.post("",plan()).status_code,201)
        for i,phase in enumerate(PHASES["pdca"],1):
            self.assertEqual(self.post("/tarefas",task(phase,i)).status_code,201)
        initial=event("iniciar_projeto","planejado","planejar")
        started=self.post("/transicoes",initial)
        self.assertEqual(started.status_code,201)
        replay=self.post("/transicoes",initial)
        self.assertEqual(replay.status_code,201)
        self.assertEqual(started.content,replay.content)
        self.assertEqual(self.post("/transicoes",event("avancar_fase","em_execucao","planejar")).status_code,409)
        for i,phase in enumerate(PHASES["pdca"],1):
            t=f"DEMO-T{i}"
            for act,state in (("iniciar_tarefa","a_fazer"),("concluir_tarefa","em_andamento")):
                self.assertEqual(self.post("/transicoes",event(act,"em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado=state)).status_code,201)
            if i<4:self.assertEqual(self.post("/transicoes",event("avancar_fase","em_execucao",phase)).status_code,201)
        self.assertEqual(self.post("/transicoes",event("enviar_revisao","em_execucao","agir",medicao=80)).status_code,201)
        self.assertEqual(self.post("/transicoes",event("aprovar","em_revisao","agir","DEMO-RESP")).status_code,409)
        r=self.post("/transicoes",event("aprovar","em_revisao","agir","DEMO-REVISOR"))
        self.assertEqual(r.status_code,201)
        for flag in ("acao_autorizada","execucao_operacional","medicao_verificada","ganho_financeiro_real","identidades_verificadas"):
            self.assertFalse(r.json()[flag])
        self.assertEqual(self.get("/indicadores?data_referencia=2027-01-02").json()["metas_atingidas_pct"],100)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-PROJ-1").json()["projeto"]["resultado"]["ganho_direcional"],20)
        self.assertEqual(len(self.get("/historico?codigo=DEMO-PROJ-1").json()["eventos"]),14)
        p=Path(self.paths["QUALITYRPA_PROJECTS_PATH"])
        before=p.read_bytes()
        executive=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-02",headers=self.headers)
        self.assertEqual(executive.status_code,200)
        k=executive.json()["modulos"]["projetos"]
        self.assertEqual(k["status"],"disponivel")
        self.assertEqual(k["indicadores"]["metas_atingidas_pct"],100)
        self.assertEqual(before,p.read_bytes())
        self.assertFalse(Path(self.paths["QUALITYRPA_ADMIN_PATH"]).exists())

    def test_invalid_and_dashboard(self):
        bad=self.post("",plan(objetivo_demo="private-not-demo"))
        self.assertEqual(bad.status_code,422)
        self.assertNotIn("private-not-demo",bad.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-02-30").status_code,422)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE").status_code,404)
        page=self.client.get("/projetos-melhoria")
        self.assertEqual(page.status_code,200)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        for text in ("Quadro Kanban","Plano de ação 5W2H","PDCA","DMAIC"):
            self.assertIn(text,page.text.upper() if text in ("PDCA","DMAIC") else page.text)
        self.assertNotIn("localStorage",page.text)
        self.assertNotIn("innerHTML",page.text)
        self.assertIn("/projetos-melhoria",self.client.get("/dashboard").text)
        self.assertIn("/projetos-melhoria",self.client.get("/gestao-empresarial").text)
