import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore
from app.production_planning import ProductionStore,Shift,Order
from test_production_planning import shift,order
from test_risk_management import risk,mitigation,incident,continuity,event


class RiskHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"risks.sqlite"
        self.stock=Path(tmp.name)/"stock.sqlite"
        self.pcp=Path(tmp.name)/"pcp.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_RISK_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
            "QUALITYRPA_PRODUCTION_PLAN_PATH":str(self.pcp),"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/riscos"

    def post(self,path,payload):
        return self.client.post(self.root+path,json=payload,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def ok(self,path,payload):
        r=self.post(path,payload)
        self.assertEqual(r.status_code,201,r.text)
        for flag in ("acao_autorizada","identidades_verificadas","controle_verificado","risco_real_certificado",
                     "contingencia_acionada","incidente_real_encerrado","restauracao_real_executada","seguranca_operacional_autorizada"):
            self.assertFalse(r.json()[flag])
        return r

    def test_auth_and_isolation(self):
        for headers in ({},{"X-API-Key":"bad"}):
            for path,payload in (("/registros",risk()),("/mitigacoes",mitigation()),("/incidentes",incident()),
                                 ("/continuidade",continuity()),("/eventos",event("risco","DEMO-R1","iniciar","identificado"))):
                with self.subTest(path=path):
                    self.assertEqual(self.client.post(self.root+path,json=payload,headers=headers).status_code,401)
            for path in ("/resumo","/detalhes?tipo=risco&codigo=DEMO-R1","/indicadores?data_referencia=2027-01-01",
                         "/contexto?tipo=producao&codigo=DEMO-OP1"):
                self.assertEqual(self.client.get(self.root+path,headers=headers).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_RISK_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_RISK_PATH":str(self.stock)}):
            self.assertEqual(self.get("/resumo").status_code,503)
            self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=self.headers).status_code,503)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.stock.exists())
        InventoryStore(self.stock)
        before=self.stock.read_bytes()
        try:
            os.link(self.stock,self.path)
        except OSError:
            return
        self.assertEqual(self.get("/resumo").status_code,503)
        self.assertEqual(self.stock.read_bytes(),before)

    def test_end_to_end_review_context_and_metrics(self):
        pcp=ProductionStore(self.pcp)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        before=self.pcp.read_bytes()
        self.assertEqual(self.post("/mitigacoes",mitigation()).status_code,404)
        self.ok("/registros",risk())
        self.ok("/mitigacoes",mitigation())
        self.ok("/incidentes",incident())
        self.ok("/continuidade",continuity())
        self.ok("/eventos",event("risco","DEMO-R1","iniciar","identificado"))
        residual=event("risco","DEMO-R1","submeter","em_tratamento",probabilidade_residual=2,impacto_residual=3)
        self.assertEqual(self.post("/eventos",residual).status_code,409)
        for action,state,actor in (("iniciar","planejado","DEMO-RESP"),("submeter","em_simulacao","DEMO-RESP"),
                                  ("aprovar","em_revisao","DEMO-REV")):
            self.ok("/eventos",event("mitigacao","DEMO-M1",action,state,actor))
        self.ok("/eventos",residual)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-01-06").json()["riscos_criticos"],1)
        self.assertEqual(self.post("/eventos",event("risco","DEMO-R1","aprovar","em_revisao")).status_code,409)
        e=event("risco","DEMO-R1","aprovar","em_revisao","DEMO-REV")
        done=self.ok("/eventos",e)
        self.assertEqual(done.content,self.ok("/eventos",e).content)
        self.assertEqual(self.post("/eventos",{**e,"evidencia_demo":"DEMO-DIFF"}).status_code,409)
        self.assertEqual(done.json()["evento"]["residual_revisado"]["pontuacao"],6)
        for action,state,actor in (("iniciar","aberto","DEMO-RESP"),("submeter","em_analise","DEMO-RESP"),
                                  ("aprovar","em_revisao","DEMO-REV")):
            self.ok("/eventos",event("incidente","DEMO-I1",action,state,actor))
        self.ok("/eventos",event("continuidade","DEMO-C1","iniciar","planejado"))
        self.ok("/eventos",event("continuidade","DEMO-C1","submeter","em_simulacao",rto_exercicio_min=90,rpo_exercicio_min=20))
        self.ok("/eventos",event("continuidade","DEMO-C1","aprovar","em_revisao","DEMO-REV"))
        m=self.get("/indicadores?data_referencia=2027-01-06").json()
        self.assertEqual((m["riscos_moderados"],m["incidentes_encerrados"],m["continuidade_metas_pct"]),(1,1,100))
        self.assertEqual(m["matriz_p2_i3"],1)
        self.assertEqual(len(self.get("/detalhes?tipo=risco&codigo=DEMO-R1").json()["eventos"]),3)
        r=self.get("/contexto?tipo=producao&codigo=DEMO-OP1")
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["referencia"]["dados"]["demanda"],100)
        self.assertFalse(r.json()["vinculo_verificado"])
        self.assertEqual(len(self.get("/resumo").json()["mitigacoes"]),1)
        risk_before=self.path.read_bytes()
        r=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-06",headers=self.headers)
        self.assertEqual(r.status_code,200)
        metrics=r.json()["modulos"]["riscos"]["indicadores"]
        self.assertEqual(metrics["continuidade_metas_pct"],100)
        self.assertFalse(any(k.startswith("matriz_") for k in metrics))
        self.assertEqual(self.path.read_bytes(),risk_before)
        self.assertEqual(self.pcp.read_bytes(),before)

    def test_neutral_validation_and_dashboard(self):
        r=self.post("/registros",risk(descricao="private-user-data"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-user-data",r.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        self.assertEqual(self.get("/detalhes?tipo=risco&codigo=DEMO-NONE").status_code,404)
        p=self.client.get("/riscos")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Matriz 5 × 5","RTO","RPO","Histórico de eventos","somente leitura"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp","/comercial"):
            self.assertIn("/riscos",self.client.get(url).text)
