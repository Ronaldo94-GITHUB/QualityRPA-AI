import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore,MaterialCreate
from test_warehouse import location,receipt,pick,event,count


class WarehouseHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"warehouse.sqlite"
        self.stock=Path(tmp.name)/"stock.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_WAREHOUSE_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
                                   "QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/logistica"

    def post(self,path,d):
        return self.client.post(self.root+path,json=d,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_security_and_separate_paths(self):
        for suffix in ("/resumo","/rastrear?lote=DEMO-L1","/indicadores?data_referencia=2027-01-01","/contexto?material=DEMO-MAT"):
            self.assertEqual(self.client.get(self.root+suffix).status_code,401)
            self.assertEqual(self.client.get(self.root+suffix,headers={"X-API-Key":"bad"}).status_code,401)
        for suffix,data in (("/enderecos",location()),("/recebimentos",receipt()),("/separacoes",pick()),("/eventos",event()),("/contagens",count())):
            self.assertEqual(self.client.post(self.root+suffix,json=data).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_WAREHOUSE_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_WAREHOUSE_PATH":str(self.stock)}):
            self.assertEqual(self.get("/resumo").status_code,503)
            self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=self.headers).status_code,503)
        self.assertFalse(self.stock.exists())
        self.assertFalse(self.path.exists())
        InventoryStore(self.stock)
        try:
            os.link(self.stock,self.path)
        except OSError:
            return
        before=self.stock.read_bytes()
        self.assertEqual(self.get("/resumo").status_code,503)
        self.assertEqual(before,self.stock.read_bytes())

    def test_workflow_and_context_preserves_other_ledger(self):
        inv=InventoryStore(self.stock)
        inv.create(MaterialCreate(codigo="DEMO-MAT",unidade="UN",estoque_minimo=1))
        before=self.stock.read_bytes()
        self.assertEqual(self.post("/enderecos",location()).status_code,201)
        self.assertEqual(self.post("/recebimentos",receipt()).status_code,201)
        self.assertEqual(self.post("/recebimentos",receipt(codigo="DEMO-L2",quantidade=20,data_recebimento="2026-12-05",validade="2027-01-10")).status_code,201)
        r=self.post("/separacoes",pick(politica="FEFO"))
        self.assertEqual(r.status_code,201,r.text)
        self.assertEqual([a["lote"] for a in r.json()["separacao"]["alocacoes"]],["DEMO-L2","DEMO-L1"])
        self.assertEqual(self.post("/eventos",event(ator_demo="DEMO-PICK")).status_code,409)
        e=event()
        done=self.post("/eventos",e)
        self.assertEqual(done.status_code,201)
        self.assertEqual(done.content,self.post("/eventos",e).content)
        self.assertFalse(done.json()["expedicao_real"])
        self.assertFalse(done.json()["estoque_externo_movimentado"])
        self.assertFalse(done.json()["acao_autorizada"])
        c=self.post("/contagens",count(quantidade_contada=85))
        self.assertEqual(c.status_code,201)
        self.assertEqual(c.json()["contagem"]["divergencia"],-5)
        t=self.get("/rastrear?lote=DEMO-L1")
        self.assertEqual(t.json()["lote"]["saldo"],90)
        self.assertEqual(len(t.json()["eventos"]),1)
        self.assertEqual(self.get("/contexto?material=DEMO-MAT").json()["estoque"]["dados"]["disponivel"],0)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-01-01").json()["expedicoes_simuladas"],1)
        warehouse_before=self.path.read_bytes()
        result=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-01",headers=self.headers)
        self.assertEqual(result.status_code,200)
        self.assertEqual(result.json()["modulos"]["logistica"]["indicadores"]["contagens_divergentes"],1)
        self.assertEqual(warehouse_before,self.path.read_bytes())
        self.assertEqual(before,self.stock.read_bytes())

    def test_neutral_validation_and_dashboard(self):
        rr=self.post("/recebimentos",receipt(codigo="private-user-data"))
        self.assertEqual(rr.status_code,422)
        self.assertNotIn("private-user-data",rr.text)
        self.assertEqual(self.get("/rastrear?lote=DEMO-NONE").status_code,404)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        p=self.client.get("/logistica")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Recebimento e lote","Separação de pedidos","Inventário cíclico","Rastreabilidade","FIFO","FEFO"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/estoque"):
            self.assertIn('/logistica',self.client.get(url).text)
