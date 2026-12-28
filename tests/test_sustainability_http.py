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
from test_sustainability import study, event


class ResourceHTTPTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.path=Path(t.name)/"resources.sqlite"
        self.stock=Path(t.name)/"stock.sqlite"
        self.pcp=Path(t.name)/"pcp.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_RESOURCES_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
            "QUALITYRPA_PRODUCTION_PLAN_PATH":str(self.pcp),"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/sustentabilidade"

    def post(self,path,payload):
        return self.client.post(self.root+path,json=payload,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def ok(self,path,payload):
        r=self.post(path,payload)
        self.assertEqual(r.status_code,201,r.text)
        for flag in ("acao_autorizada","identidades_verificadas","medicao_real_verificada","inventario_emissoes_certificado",
                     "conformidade_ambiental_certificada","economia_real_verificada","lancamento_financeiro","equipamento_controlado"):
            self.assertFalse(r.json()[flag])
        return r

    def test_auth_and_isolation(self):
        for headers in ({},{"X-API-Key":"bad"}):
            for path,payload in (("/estudos",study()),("/eventos",event("submeter","rascunho"))):
                self.assertEqual(self.client.post(self.root+path,json=payload,headers=headers).status_code,401)
            for path in ("/resumo","/detalhes?codigo=DEMO-REC1","/indicadores?data_referencia=2026-12-29",
                         "/contexto?tipo=producao&codigo=DEMO-OP1"):
                self.assertEqual(self.client.get(self.root+path,headers=headers).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_RESOURCES_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_RESOURCES_PATH":str(self.stock)}):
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

    def test_workflow_context_and_executive_snapshot(self):
        pcp=ProductionStore(self.pcp)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        before=self.pcp.read_bytes()
        self.assertEqual(self.ok("/estudos",study()).json()["estudo"]["analise"]["energia_intensidade"],8)
        self.assertEqual(self.post("/estudos",study(energia_wh=1)).status_code,409)
        self.ok("/eventos",event("submeter","rascunho"))
        self.assertEqual(self.post("/eventos",event("aprovar","em_revisao")).status_code,409)
        e=event("aprovar","em_revisao","DEMO-REV")
        r=self.ok("/eventos",e)
        self.assertEqual(r.content,self.ok("/eventos",e).content)
        self.assertEqual(self.post("/eventos",{**e,"evidencia_demo":"DEMO-DIFF"}).status_code,409)
        m=self.get("/indicadores?data_referencia=2026-12-29").json()
        self.assertEqual((m["recursos_revisados"],m["recursos_metas_atingidas"],m["recursos_metas_revisadas"]),(1,2,3))
        self.assertEqual(self.get("/detalhes?codigo=DEMO-REC1").json()["estudo"]["status"],"revisado")
        self.assertEqual(len(self.get("/resumo").json()["estudos"]),1)
        r=self.get("/contexto?tipo=producao&codigo=DEMO-OP1").json()
        self.assertEqual(r["referencia"]["dados"]["demanda"],100)
        self.assertFalse(r["dados_importados"])
        resources_before=self.path.read_bytes()
        r=self.client.get("/api/v3/gestao/resumo?data_referencia=2026-12-29",headers=self.headers)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["modulos"]["sustentabilidade"]["indicadores"]["recursos_metas_atingidas"],2)
        self.assertEqual(self.path.read_bytes(),resources_before)
        self.assertEqual(self.pcp.read_bytes(),before)

    def test_neutral_validation_and_dashboard(self):
        r=self.post("/estudos",study(descricao="private-user-data"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-user-data",r.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE").status_code,404)
        p=self.client.get("/sustentabilidade")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("linha de base","CO₂e","Histórico de eventos","Intensidade por unidade produzida"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp","/custos-industriais","/riscos"):
            self.assertIn("/sustentabilidade",self.client.get(url).text)
