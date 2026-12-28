import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.executive import SOURCES
from app.inventory import InventoryStore, MaterialCreate
from app.industrial_history import HistoryStore


class ExecutiveHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.paths={name:Path(tmp.name)/(name+".sqlite") for name in SOURCES}
        env=patch.dict(os.environ,{**{v[0]:str(self.paths[name]) for name,v in SOURCES.items()},
                                   "QUALITYRPA_AI_AUDIT_PATH":"","QUALITYRPA_INTEGRATION_KEY":"synthetic-"+"x"*40})
        env.start()
        self.addCleanup(env.stop)
        # Preserve conftest's shared allowed-host setting. Runtime is loopback-only.
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":os.environ["QUALITYRPA_INTEGRATION_KEY"]}
        self.root="/api/v3/gestao"
        self.query="?data_referencia=2027-01-02"

    def test_auth_missing_and_no_creation(self):
        for path in ("/resumo","/relatorio.csv"):
            self.assertEqual(self.client.get(self.root+path+self.query).status_code,401)
            self.assertEqual(self.client.get(self.root+path+self.query,headers={"X-API-Key":"invalid"}).status_code,401)
        r=self.client.get(self.root+"/resumo"+self.query,headers=self.headers)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["fontes_disponiveis"],0)
        self.assertFalse(any(p.exists() for p in self.paths.values()))
        self.assertEqual(r.headers["cache-control"],"no-store")
        with patch.dict(os.environ,{"QUALITYRPA_INTEGRATION_KEY":""}):
            self.assertEqual(self.client.get(self.root+"/resumo"+self.query,headers=self.headers).status_code,503)

    def test_report_and_dashboard(self):
        inv=InventoryStore(self.paths["estoque"])
        inv.create(MaterialCreate(codigo="DEMO-ITEM",unidade="UN",estoque_minimo=1))
        history=HistoryStore(self.paths["industrial"])
        history.save("production","DEMO-SETOR","DEMO-M1",{"oee_pct":90.0,"units_per_running_hour":65.0})
        before={k:p.read_bytes() for k,p in self.paths.items() if p.exists()}
        q=self.query+"&equipamento=DEMO-M1&meta_oee=90"
        r=self.client.get(self.root+"/resumo"+q,headers=self.headers)
        self.assertEqual(r.status_code,200)
        d=r.json()
        self.assertEqual(d["fontes_disponiveis"],2)
        self.assertEqual(d["metas"][1]["status"],"atingida")
        self.assertTrue(d["somente_leitura"])
        for flag in ("dados_verificados","execucao_operacional","acao_autorizada","gravacao_externa"):
            self.assertFalse(d[flag])
        csv=self.client.get(self.root+"/relatorio.csv"+q,headers=self.headers)
        self.assertEqual(csv.status_code,200)
        self.assertIn("attachment",csv.headers["content-disposition"])
        self.assertIn("ultimo_oee_pct;90.0;90;minimo;atingida",csv.text)
        self.assertNotIn("DEMO-ITEM",csv.text)
        self.assertEqual(before,{k:p.read_bytes() for k,p in self.paths.items() if p.exists()})
        page=self.client.get("/gestao-empresarial")
        self.assertEqual(page.status_code,200)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertIn("Metas exemplificativas",page.text)
        self.assertNotIn("localStorage",page.text)
        self.assertNotIn("innerHTML",page.text)
        self.assertIn('/gestao-empresarial',self.client.get("/dashboard").text)
        self.assertIn('/gestao-empresarial',self.client.get("/processos-administrativos").text)

    def test_invalid_query_redacted(self):
        for q in ("?data_referencia=2027-02-31",self.query+"&meta_oee=101",
                  self.query+"&meta_sla=-1",self.query+"&equipamento=not-a-demo-code"):
            r=self.client.get(self.root+"/resumo"+q,headers=self.headers)
            self.assertEqual(r.status_code,422)
            self.assertNotIn("not-a-demo-code",r.text)
        self.assertFalse(any(p.exists() for p in self.paths.values()))
