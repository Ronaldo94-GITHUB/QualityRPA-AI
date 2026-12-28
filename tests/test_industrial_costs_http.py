import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore
from app.production_planning import ProductionStore,Shift,Order
from test_industrial_costs import center,study,event
from test_production_planning import shift,order


class CostHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"costs.sqlite"
        self.stock=Path(tmp.name)/"stock.sqlite"
        self.pcp=Path(tmp.name)/"pcp.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_COSTS_PATH":str(self.path),
            "QUALITYRPA_INVENTORY_PATH":str(self.stock),"QUALITYRPA_PRODUCTION_PLAN_PATH":str(self.pcp),
            "QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/custos"

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_authentication_and_isolation(self):
        for suffix in ("/resumo","/detalhes?codigo=DEMO-CUSTO1","/indicadores?data_referencia=2027-01-01","/contexto?tipo=roi&codigo=DEMO-L1"):
            for headers in ({},{"X-API-Key":"bad"}):
                with self.subTest(suffix=suffix,valid=False):
                    self.assertEqual(self.client.get(self.root+suffix,headers=headers).status_code,401)
        for suffix,body in (("/centros",center()),("/estudos",study()),("/eventos",event())):
            for headers in ({},{"X-API-Key":"bad"}):
                self.assertEqual(self.client.post(self.root+suffix,json=body,headers=headers).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_COSTS_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_COSTS_PATH":str(self.stock)}):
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

    def test_all_studies_review_and_source_context(self):
        pcp=ProductionStore(self.pcp)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        before=self.pcp.read_bytes()
        self.assertEqual(self.post("/estudos",study()).status_code,404)
        self.assertEqual(self.post("/centros",center()).status_code,201)
        for i,kind in enumerate(("producao","manutencao","copq","desperdicio","custo_hora","roi")):
            code="DEMO-CUSTO1" if kind=="roi" else f"DEMO-CUSTO{i+2}"
            result=self.post("/estudos",study(kind,codigo=code))
            self.assertEqual(result.status_code,201,result.text)
            self.assertEqual(result.json()["estudo"]["tipo"],kind)
            for flag in ("acao_autorizada","estimativa_contabil_certificada","lancamento_financeiro","pagamento_real","ganho_financeiro_verificado","identidades_verificadas"):
                self.assertFalse(result.json()[flag])
        self.assertEqual(self.post("/eventos",event()).status_code,201)
        self.assertEqual(self.post("/eventos",event("aprovar","em_revisao")).status_code,409)
        e=event("aprovar","em_revisao","DEMO-REV")
        result=self.post("/eventos",e)
        self.assertEqual(result.status_code,201)
        self.assertEqual(result.content,self.post("/eventos",e).content)
        self.assertEqual(result.json()["evento"]["estado_novo"],"revisado")
        self.assertEqual(self.post("/eventos",{**e,"evidencia_demo":"DEMO-X"}).status_code,409)
        r=self.get("/contexto?tipo=producao&codigo=DEMO-OP1")
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["referencia"]["dados"]["demanda"],100)
        self.assertFalse(r.json()["custos_importados"])
        self.assertEqual(len(self.get("/detalhes?codigo=DEMO-CUSTO1").json()["eventos"]),2)
        self.assertEqual(len(self.get("/resumo").json()["estudos"]),6)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-01-01").json()["roi_revisados_positivos_pct"],100)
        cost_before=self.path.read_bytes()
        r=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-01",headers=self.headers)
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.json()["modulos"]["custos"]["indicadores"]["estudos_custos"],6)
        self.assertEqual(self.path.read_bytes(),cost_before)
        self.assertEqual(self.pcp.read_bytes(),before)

    def test_neutral_validation_and_dashboard(self):
        result=self.post("/estudos",study(codigo="private-user-data"))
        self.assertEqual(result.status_code,422)
        self.assertNotIn("private-user-data",result.text)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE").status_code,404)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        p=self.client.get("/custos-industriais")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Centros de custos","Novo estudo de custos","COPQ","ROI","Histórico de revisão"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp"):
            self.assertIn("/custos-industriais",self.client.get(url).text)
