import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore
from app.production_planning import ProductionStore, Shift, Order
from test_production_planning import shift, order
from test_competencies import role, assessment, plan, event


class SkillsHTTPTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"skills.sqlite"
        self.stock=Path(t.name)/"stock.sqlite"
        self.pcp=Path(t.name)/"pcp.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_SKILLS_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
            "QUALITYRPA_PRODUCTION_PLAN_PATH":str(self.pcp),"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/competencias"

    def post(self,path,payload):
        return self.client.post(self.root+path,json=payload,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def ok(self,path,payload):
        r=self.post(path,payload)
        self.assertEqual(r.status_code,201,r.text)
        for flag in ("acao_autorizada","identidades_verificadas","qualificacao_real_certificada","treinamento_real_verificado",
                     "decisao_trabalhista","autorizacao_operacional","perfil_real_avaliado","competencia_atualizada_automaticamente"):
            self.assertFalse(r.json()[flag])
        return r

    def test_auth_and_isolation(self):
        for headers in ({},{"X-API-Key":"bad"}):
            for path,payload in (("/funcoes",role()),("/avaliacoes",assessment()),("/planos",plan()),
                                 ("/eventos",event("avaliacao","DEMO-AV1","submeter","rascunho"))):
                self.assertEqual(self.client.post(self.root+path,json=payload,headers=headers).status_code,401)
            for path in ("/resumo","/detalhes?tipo=avaliacao&codigo=DEMO-AV1","/matriz?codigo=DEMO-AV1&data_referencia=2026-12-29",
                         "/indicadores?data_referencia=2026-12-29","/contexto?tipo=producao&codigo=DEMO-OP1"):
                self.assertEqual(self.client.get(self.root+path,headers=headers).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_SKILLS_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_SKILLS_PATH":str(self.stock)}):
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

    def test_workflow_and_executive_snapshot(self):
        pcp=ProductionStore(self.pcp)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        pcp_before=self.pcp.read_bytes()
        self.assertEqual(self.post("/avaliacoes",assessment()).status_code,404)
        self.ok("/funcoes",role())
        self.ok("/avaliacoes",assessment())
        self.assertEqual(self.post("/planos",plan()).status_code,409)
        self.ok("/eventos",event("avaliacao","DEMO-AV1","submeter","rascunho"))
        self.assertEqual(self.post("/eventos",event("avaliacao","DEMO-AV1","aprovar","em_revisao")).status_code,409)
        e=event("avaliacao","DEMO-AV1","aprovar","em_revisao","DEMO-REV")
        r=self.ok("/eventos",e)
        self.assertEqual(r.content,self.ok("/eventos",e).content)
        self.assertEqual(self.post("/eventos",{**e,"evidencia_demo":"DEMO-DIFF"}).status_code,409)
        matrix=self.get("/matriz?codigo=DEMO-AV1&data_referencia=2026-12-27").json()
        self.assertTrue(matrix["revisado_na_referencia"])
        self.assertEqual(matrix["matriz"][1]["situacao"],"vencida")
        before=self.get("/detalhes?tipo=avaliacao&codigo=DEMO-AV1").content
        self.ok("/planos",plan())
        self.ok("/eventos",event("plano","DEMO-PL1","submeter","planejado",minutos_declarados=90,data_evento="2026-12-27"))
        self.ok("/eventos",event("plano","DEMO-PL1","aprovar","em_revisao","DEMO-REV",data_evento="2026-12-27"))
        self.assertEqual(before,self.get("/detalhes?tipo=avaliacao&codigo=DEMO-AV1").content)
        result=self.get("/indicadores?data_referencia=2026-12-27").json()
        self.assertEqual((result["competencias_cobertura_pct"],result["competencias_minutos_treinamento_revisados"]),(50,90))
        self.assertEqual(len(self.get("/resumo").json()["planos"]),1)
        result=self.get("/contexto?tipo=producao&codigo=DEMO-OP1").json()
        self.assertEqual(result["referencia"]["dados"]["demanda"],100)
        self.assertFalse(result["competencias_inferidas"])
        before=self.path.read_bytes()
        r=self.client.get("/api/v3/gestao/resumo?data_referencia=2026-12-27",headers=self.headers)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["modulos"]["competencias"]["indicadores"]["competencias_cobertura_pct"],50)
        self.assertNotIn("DEMO-PERFIL1",r.text)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.pcp.read_bytes(),pcp_before)

    def test_validation_and_dashboard(self):
        r=self.post("/funcoes",role(nome="private-user-data"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-user-data",r.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        self.assertEqual(self.get("/detalhes?tipo=plano&codigo=DEMO-NONE").status_code,404)
        p=self.client.get("/competencias")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Matriz de habilidades","Plano de desenvolvimento","Histórico de eventos","Somente leitura"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp","/ordens-servico","/auditorias-qualidade"):
            self.assertIn("/competencias",self.client.get(url).text)
