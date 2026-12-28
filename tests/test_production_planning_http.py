import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore,MaterialCreate,StockMovement
from app.assets import AssetStore,AssetCreate
from test_production_planning import shift,order,event


class ProductionHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        folder=Path(tmp.name)
        self.paths={"QUALITYRPA_PRODUCTION_PLAN_PATH":str(folder/"pcp.sqlite"),
                    "QUALITYRPA_INVENTORY_PATH":str(folder/"stock.sqlite"),
                    "QUALITYRPA_ASSETS_PATH":str(folder/"assets.sqlite"),
                    "QUALITYRPA_ENGINEERING_PATH":str(folder/"maps.sqlite")}
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/pcp"

    def post(self,path,d):
        return self.client.post(self.root+path,json=d,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_auth_disabled_and_collisions(self):
        for suffix in ("/turnos","/detalhes?codigo=DEMO-T1","/prontidao?codigo=DEMO-T1","/historico?codigo=DEMO-OP1","/indicadores?data_referencia=2027-01-01"):
            self.assertEqual(self.client.get(self.root+suffix).status_code,401)
            self.assertEqual(self.client.get(self.root+suffix,headers={"X-API-Key":"wrong"}).status_code,401)
        for suffix,data in (("/turnos",shift()),("/ordens",order()),("/eventos",event())):
            self.assertEqual(self.client.post(self.root+suffix,json=data).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_PRODUCTION_PLAN_PATH":""}):
            self.assertEqual(self.get("/turnos").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_PRODUCTION_PLAN_PATH":self.paths["QUALITYRPA_INVENTORY_PATH"]}):
            self.assertEqual(self.get("/turnos").status_code,503)
            self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=self.headers).status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_INVENTORY_PATH"]).exists())
        self.assertFalse(Path(self.paths["QUALITYRPA_PRODUCTION_PLAN_PATH"]).exists())

    def test_http_production_and_preservation(self):
        s=self.post("/turnos",shift())
        self.assertEqual(s.status_code,201)
        self.assertEqual(s.json()["turno"]["capacidade_seg"],25200)
        self.assertEqual(self.post("/ordens",order()).status_code,201)
        self.assertEqual(self.post("/ordens",order(codigo="DEMO-B")).status_code,409)
        r=self.get("/prontidao?codigo=DEMO-T1")
        self.assertEqual(r.json()["materiais"]["status"],"arquivo_ausente")
        self.assertFalse(Path(self.paths["QUALITYRPA_INVENTORY_PATH"]).exists())
        self.assertFalse(Path(self.paths["QUALITYRPA_ASSETS_PATH"]).exists())
        inv=InventoryStore(self.paths["QUALITYRPA_INVENTORY_PATH"])
        inv.create(MaterialCreate(codigo="DEMO-MAT",unidade="UN",estoque_minimo=1))
        inv.move(StockMovement(codigo="DEMO-MAT",operacao_id=uuid4().hex,tipo="entrada",quantidade=150))
        asset=AssetStore(self.paths["QUALITYRPA_ASSETS_PATH"])
        asset.create_asset(AssetCreate(codigo="DEMO-M1",categoria="maquina",setor="DEMO-SETOR",localizacao="DEMO-LOCAL",criticidade="alta"))
        before={k:Path(v).read_bytes() for k,v in self.paths.items() if k in {"QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH"}}
        r=self.get("/prontidao?codigo=DEMO-T1")
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["materiais"]["dados"][0]["falta"],50)
        self.assertTrue(r.json()["manutencao"]["dados"]["equipamento_cadastrado"])
        self.assertFalse(r.json()["leitura_atomica_global"])
        self.assertEqual(self.post("/eventos",event(actor="DEMO-OPERADOR")).status_code,409)
        e=event()
        first=self.post("/eventos",e)
        self.assertEqual(first.status_code,201)
        self.assertEqual(first.content,self.post("/eventos",e).content)
        self.assertEqual(self.post("/eventos",event("iniciar","aprovada_simulacao","DEMO-OPERADOR")).status_code,201)
        done=self.post("/eventos",event("concluir","em_simulacao","DEMO-OPERADOR",total_declarado=98,conformes_declarados=96))
        self.assertEqual(done.status_code,201)
        self.assertEqual(done.json()["evento"]["resultado"]["refugo"],2)
        self.assertFalse(done.json()["acao_autorizada"])
        self.assertFalse(done.json()["estoque_movimentado"])
        self.assertFalse(done.json()["maquina_liberada"])
        self.assertEqual(len(self.get("/historico?codigo=DEMO-OP1").json()["eventos"]),3)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-T1").json()["resumo"]["conformes_declarados"],96)
        path=Path(self.paths["QUALITYRPA_PRODUCTION_PLAN_PATH"])
        digest=path.read_bytes()
        executive=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-02",headers=self.headers)
        self.assertEqual(executive.status_code,200)
        report=executive.json()["modulos"]["pcp"]
        self.assertEqual(report["status"],"disponivel")
        self.assertEqual(report["indicadores"]["atendimento_demanda_encerrada_pct"],96)
        self.assertEqual(digest,path.read_bytes())
        self.assertEqual(before,{k:Path(self.paths[k]).read_bytes() for k in before})
        self.assertFalse(Path(self.paths["QUALITYRPA_ENGINEERING_PATH"]).exists())

    def test_invalid_and_dashboard(self):
        r=self.post("/ordens",order(codigo="private-not-demo"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-not-demo",r.text)
        self.assertEqual(self.get("/detalhes?codigo=DEMO-NONE").status_code,404)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-02-30").status_code,422)
        page=self.client.get("/pcp")
        self.assertEqual(page.status_code,200)
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        for word in ("Planejamento e Controle da Produção","Programar turno","Sequência sugerida","Consulta de materiais e manutenção"):
            self.assertIn(word,page.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,page.text)
        for url in ("/dashboard","/gestao-empresarial","/engenharia-processos"):
            self.assertIn('/pcp',self.client.get(url).text)
