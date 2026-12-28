import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from test_admin_processes import process, opening, event


class AdminHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.paths={"QUALITYRPA_ADMIN_PATH":str(folder/"admin.sqlite"),
                    "QUALITYRPA_AUTOMATION_PATH":str(folder/"automation.sqlite"),
                    "QUALITYRPA_INVENTORY_PATH":str(folder/"inventory.sqlite")}
        key="synthetic-"+"x"*40
        # Do not override the shared test-host environment: the first request
        # initializes the app's security middleware for the entire test run.
        # conftest permits testserver only inside pytest; runtime defaults stay
        # loopback-only. The client here uses the real loopback hostname.
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/administrativo"

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def test_auth_disabled_and_separation(self):
        for path in ("/processos","/solicitacoes","/mapa?codigo=DEMO-PROC-1",
                     "/solicitacoes/detalhes?codigo=DEMO-SOL-1","/historico?codigo=DEMO-SOL-1",
                     "/indicadores?data_referencia=2026-12-27",
                     "/automacao?codigo=DEMO-SOL-1&workflow_id="+"0"*32):
            self.assertEqual(self.client.get(self.root+path).status_code,401)
        for path,data in (("/processos",process()),("/solicitacoes",opening()),
                          ("/transicoes",event("aprovar","aberta","DEMO-APROVADOR"))):
            self.assertEqual(self.client.post(self.root+path,json=data).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_ADMIN_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_ADMIN_PATH":""}):
            self.assertEqual(self.get("/processos").status_code,503)
        for variable in ("QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_INVENTORY_PATH"):
            with patch.dict(os.environ,{"QUALITYRPA_ADMIN_PATH":self.paths[variable]}):
                self.assertEqual(self.get("/processos").status_code,503)
                route="/api/v2/automacao/indicadores" if "AUTOMATION" in variable else "/api/v3/estoque/materiais"
                self.assertEqual(self.client.get(route,headers=self.headers).status_code,503)
            self.assertFalse(Path(self.paths[variable]).exists())

    def test_lifecycle_and_automation_reference(self):
        self.assertEqual(self.post("/processos",process()).status_code,201)
        self.assertEqual(self.post("/solicitacoes",opening()).status_code,201)
        self.assertEqual(self.get("/mapa?codigo=DEMO-PROC-1").json()["mapa"]["tipo"],"bpmn_simplificada")
        self.assertEqual(self.post("/transicoes",event("aprovar","aberta","DEMO-R1")).status_code,409)
        d=event("aprovar","aberta","DEMO-APROVADOR")
        response=self.post("/transicoes",d)
        self.assertEqual(response.status_code,201)
        replay=self.post("/transicoes",d)
        self.assertEqual(replay.status_code,201)
        self.assertEqual(response.json(),replay.json())
        self.assertEqual(response.content,replay.content)
        for flag in ("acao_autorizada","execucao_operacional","automacao_disparada","identidades_verificadas","gravacao_externa"):
            self.assertFalse(response.json()[flag])
        for task,actor in (("DEMO-T1","DEMO-R1"),("DEMO-T2","DEMO-R2")):
            self.assertEqual(self.post("/transicoes",event("concluir_tarefa","em_execucao",actor,tarefa=task)).status_code,201)
        self.assertEqual(self.post("/transicoes",event("aprovar_final","em_revisao","DEMO-REVISOR")).status_code,201)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-12-28").json()["sla_pct"],100)
        self.assertEqual(len(self.get("/solicitacoes?status=concluida").json()["solicitacoes"]),1)
        self.assertEqual(len(self.get("/historico?codigo=DEMO-SOL-1").json()["eventos"]),4)
        self.assertEqual(self.get("/automacao?codigo=DEMO-SOL-1&workflow_id="+"0"*32).status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_AUTOMATION_PATH"]).exists())
        workflow=self.client.post("/api/v2/automacao/processos",headers=self.headers,json={
            "request_id":"demo-admin-http","ttl_seconds":3600,"ocorrencia":{
                "setor":"Producao","tipo_ocorrencia":"Defeito","descricao":"Defeito sintetico"}})
        self.assertEqual(workflow.status_code,201)
        ident=workflow.json()["id"]
        snapshot=Path(self.paths["QUALITYRPA_AUTOMATION_PATH"]).read_bytes()
        ref=self.get("/automacao?codigo=DEMO-SOL-1&workflow_id="+ident)
        self.assertEqual(ref.status_code,200)
        self.assertEqual(ref.json()["referencia"]["status"],"pending")
        self.assertFalse(ref.json()["associacao_verificada"])
        self.assertFalse(ref.json()["referencia"]["vinculo_persistido"])
        self.assertEqual(Path(self.paths["QUALITYRPA_AUTOMATION_PATH"]).read_bytes(),snapshot)

    def test_validation_and_dashboard(self):
        for data in ({**process(),"codigo":"private-not-valid"},{**process(),"confirma_simulacao":False}):
            response=self.post("/processos",data)
            self.assertEqual(response.status_code,422)
            self.assertNotIn("private-not-valid",response.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-02-30").status_code,422)
        self.assertEqual(self.get("/solicitacoes/detalhes?codigo=DEMO-UNKNOWN").status_code,404)
        page=self.client.get("/processos-administrativos")
        self.assertEqual(page.status_code,200)
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn("BPMN simplificada",page.text)
        self.assertIn("/processos-administrativos",self.client.get("/dashboard").text)
        self.assertIn("/processos-administrativos",self.client.get("/automacao").text)
        self.assertNotIn("localStorage",page.text)
        self.assertNotIn("innerHTML",page.text)
