import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app


class NCHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder=Path(self.tmp.name)
        self.paths={"QUALITYRPA_NC_PATH":str(folder/"nc.sqlite"),"QUALITYRPA_PURCHASING_PATH":str(folder/"purchase.sqlite")}
        self.key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":self.key,
                                       "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost"})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.root="/api/v3/nc"
        self.data={"codigo":"DEMO-NC-1","setor":"DEMO-SETOR","processo":"DEMO-PROCESSO","origem":"producao",
            "severidade":"alta","ocorrencia_demo":"DEMO-DEFEITO","reportante_demo":"DEMO-REPORTANTE",
            "data_deteccao":"2026-12-27","prazo":"2027-01-31","amostra_inicial":100,"nao_conformes_inicial":10,"meta_ppm":20000}

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def get(self,path=""):
        return self.client.get(self.root+path,headers=self.headers)

    def common(self,who):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-NC-1","ciclo":1,"responsavel_demo":who,"confirma_simulacao":True}

    def test_auth_disabled_and_database_collision(self):
        for route in ["","/detalhes?codigo=DEMO-NC-1","/historico","/indicadores?data_referencia=2027-01-01","/ferramentas?codigo=DEMO-NC-1"]:
            self.assertEqual(self.client.get(self.root+route).status_code,401)
        for route in ["","/investigacoes","/acoes","/acoes/conclusoes","/transicoes"]:
            self.assertEqual(self.client.post(self.root+route,json=self.data).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_NC_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_NC_PATH":""}):
            self.assertEqual(self.get().status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_NC_PATH":self.paths["QUALITYRPA_PURCHASING_PATH"]}):
            self.assertEqual(self.get().status_code,503)
            self.assertEqual(self.client.get("/api/v3/compras",headers=self.headers).status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_PURCHASING_PATH"]).exists())

    def test_http_lifecycle_and_methods(self):
        before=self.client.get("/api/v3/compras",headers=self.headers).json()
        first=self.post("",self.data)
        self.assertEqual(first.status_code,201)
        self.assertEqual(first.json(),self.post("",self.data).json())
        investigation={**self.common("DEMO-INVESTIGADOR"),"metodo":"ishikawa","categoria_causa":"material",
            "causa_demo":"DEMO-CAUSA","evidencia_demo":"DEMO-EVIDENCIA","referencias_demo":["DEMO-REF"],"data_investigacao":"2026-12-28"}
        inv=self.post("/investigacoes",investigation)
        self.assertEqual(inv.status_code,201)
        self.assertEqual(self.post("/investigacoes",investigation).json(),inv.json())
        for kind in ["corretiva","preventiva"]:
            a={**self.common("DEMO-PLANEJADOR"),"acao_codigo":"DEMO-"+kind.upper(),"tipo":kind,
                "o_que_demo":"DEMO-OQUE","por_que_demo":"DEMO-PORQUE","onde_demo":"DEMO-ONDE","como_demo":"DEMO-COMO",
                "quem_demo":"DEMO-EXECUTOR","prazo":"2027-01-10","custo_estimado_centavos":0}
            self.assertEqual(self.post("/acoes",a).status_code,201)
        def transition(action,expected,who,**kw):
            return self.post("/transicoes",{**self.common(who),"estado_esperado":expected,"acao":action,
                "evidencia_demo":"DEMO-DECISAO","data_decisao":"2026-12-28",**kw})
        self.assertEqual(transition("aprovar_plano","plano_acao","DEMO-REVISOR").status_code,201)
        self.assertEqual(transition("enviar_verificacao","em_execucao","DEMO-REVISOR").status_code,409)
        for kind in ["corretiva","preventiva"]:
            result=self.post("/acoes/conclusoes",{**self.common("DEMO-EXECUTOR"),"acao_codigo":"DEMO-"+kind.upper(),
                "evidencia_demo":"DEMO-EVID","data_conclusao":"2026-12-28"})
            self.assertEqual(result.status_code,201)
        self.assertEqual(transition("enviar_verificacao","em_execucao","DEMO-REVISOR").status_code,201)
        verified=transition("verificar","verificacao","DEMO-VERIFICADOR",amostra=100,nao_conformes=1)
        self.assertEqual(verified.status_code,201)
        self.assertEqual(verified.json()["evento"]["estado_novo"],"encerrada")
        for flag in ["acao_autorizada","execucao_operacional","conformidade_certificada","evidencia_verificada_externamente"]:
            self.assertFalse(verified.json()[flag])
        self.assertEqual(len(self.get("?status=encerrada").json()["registros"]),1)
        self.assertEqual(len(self.get("/detalhes?codigo=DEMO-NC-1").json()["acoes"]),2)
        methods=self.get("/ferramentas?codigo=DEMO-NC-1").json()
        self.assertEqual(methods["investigacao_metodo"]["metodo"],"Ishikawa")
        self.assertFalse(methods["evidencia_verificada_externamente"])
        self.assertFalse(methods["conformidade_certificada"])
        self.assertEqual(len(methods["planos_5w2h"]),2)
        self.assertEqual(len(self.get("/historico").json()["eventos"]),8)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-01").json()["verificacoes_eficazes"],1)
        self.assertEqual(self.client.get("/api/v3/compras",headers=self.headers).json(),before)

    def test_invalid_and_missing(self):
        bad=self.post("",{**self.data,"ocorrencia_demo":"private-invalid"})
        self.assertEqual(bad.status_code,422)
        self.assertNotIn("private-invalid",bad.text)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NOT-FOUND").status_code,404)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-31").status_code,422)
        self.assertEqual(self.get("/historico?before=999999999999999999999").status_code,422)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NC-1&ciclo=6").status_code,422)

    def test_dashboard_headers_and_link(self):
        page=self.client.get("/nao-conformidades")
        self.assertEqual(page.status_code,200)
        self.assertIn("Gestão da qualidade",page.text)
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn('href="/nao-conformidades"',self.client.get("/dashboard").text)
