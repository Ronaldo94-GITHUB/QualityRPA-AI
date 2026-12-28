import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch
from uuid import uuid4

from fastapi.testclient import TestClient
from app.main import app
from app.quality_audits import CHECKLISTS


class QualityAuditHTTPTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        folder=Path(self.tmp.name)
        self.paths={"QUALITYRPA_SGQ_AUDIT_PATH":str(folder/"sgq.sqlite"),"QUALITYRPA_NC_PATH":str(folder/"nc.sqlite")}
        self.key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{**self.paths,"QUALITYRPA_INTEGRATION_KEY":self.key,
                                   "QUALITYRPA_ALLOWED_HOSTS":"127.0.0.1,localhost"})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":self.key}
        self.root="/api/v3/sgq"
        self.doc={"codigo":"DEMO-POP-1","revisao":1,"tipo":"pop","setor":"DEMO-SETOR","autor_demo":"DEMO-AUTOR",
            "referencia_conteudo_demo":"DEMO-CONTEUDO-1","data_elaboracao":"2026-12-27","confirma_simulacao":True}
        self.nc={"codigo":"DEMO-NC-1","setor":"DEMO-SETOR","processo":"DEMO-PROCESSO","origem":"auditoria",
            "severidade":"alta","ocorrencia_demo":"DEMO-DEFEITO","reportante_demo":"DEMO-REPORTANTE",
            "data_deteccao":"2026-12-27","prazo":"2027-01-31","amostra_inicial":100,"nao_conformes_inicial":10,"meta_ppm":20000}
        self.plan={"codigo":"DEMO-AUD-1","tipo":"5s","setor":"DEMO-SETOR","auditor_demo":"DEMO-AUDITOR",
            "data_planejada":"2026-12-28","documento":"DEMO-POP-1","revisao_documento":1,"confirma_simulacao":True}

    def post(self,path,data):
        return self.client.post(self.root+path,json=data,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def test_auth_disabled_and_path_collision(self):
        for p in ["/documentos","/auditorias","/auditorias/detalhes?codigo=DEMO-AUD-1","/indicadores?data_referencia=2026-12-27","/historico"]:
            self.assertEqual(self.client.get(self.root+p).status_code,401)
        for p in ["/documentos","/documentos/decisoes","/auditorias","/auditorias/inspecoes","/auditorias/decisoes"]:
            self.assertEqual(self.client.post(self.root+p,json=self.doc).status_code,401)
        self.assertFalse(Path(self.paths["QUALITYRPA_SGQ_AUDIT_PATH"]).exists())
        with patch.dict(os.environ,{"QUALITYRPA_SGQ_AUDIT_PATH":""}):
            self.assertEqual(self.get("/documentos").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_SGQ_AUDIT_PATH":self.paths["QUALITYRPA_NC_PATH"]}):
            self.assertEqual(self.get("/documentos").status_code,503)
            self.assertEqual(self.client.get("/api/v3/nc",headers=self.headers).status_code,503)
        self.assertFalse(Path(self.paths["QUALITYRPA_NC_PATH"]).exists())

    def test_http_document_revision_and_audit_nc_preservation(self):
        self.assertEqual(self.client.post("/api/v3/nc",headers=self.headers,json=self.nc).status_code,201)
        before=self.client.get("/api/v3/nc",headers=self.headers).json()
        doc=self.post("/documentos",self.doc)
        self.assertEqual(doc.status_code,201)
        self.assertEqual(self.post("/documentos",self.doc).json(),doc.json())
        self.assertEqual(self.post("/auditorias",self.plan).status_code,409)
        d={"operacao_id":uuid4().hex,"codigo":"DEMO-POP-1","revisao":1,"estado_esperado":"rascunho",
            "acao":"aprovar","revisor_demo":"DEMO-REVISOR","evidencia_demo":"DEMO-EVID","data_decisao":"2026-12-27","confirma_simulacao":True}
        approved=self.post("/documentos/decisoes",d)
        self.assertEqual(approved.status_code,201)
        self.assertEqual(self.post("/documentos/decisoes",d).json(),approved.json())
        self.assertFalse(approved.json()["documento_operacional_liberado"])
        self.assertEqual(self.post("/auditorias",self.plan).status_code,201)
        self.assertEqual(self.post("/documentos",{**self.doc,"revisao":2,"referencia_conteudo_demo":"DEMO-CONT-2"}).status_code,201)
        self.assertEqual(self.post("/documentos/decisoes",{**d,"operacao_id":uuid4().hex,"revisao":2}).status_code,201)
        self.assertEqual(len(self.get("/documentos?status=vigente").json()["documentos"]),1)
        details=self.get("/auditorias/detalhes?codigo=DEMO-AUD-1").json()
        self.assertEqual(details["auditoria"]["referencia_documento_demo"],"DEMO-CONTEUDO-1")
        items=[{"item":key,"resultado":"conforme" if i else "nao_conforme",
                "evidencia_demo":f"DEMO-EVID-{i}","nc_codigo":None if i else "DEMO-NC-1"}
               for i,(key,_) in enumerate(CHECKLISTS["5s"])]
        s={"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","auditor_demo":"DEMO-AUDITOR",
           "data_inspecao":"2026-12-28","itens":items,"confirma_simulacao":True}
        submitted=self.post("/auditorias/inspecoes",s)
        self.assertEqual(submitted.status_code,201)
        self.assertEqual(self.post("/auditorias/inspecoes",s).json(),submitted.json())
        decision={"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","estado_esperado":"em_revisao","acao":"aprovar_relatorio",
                  "revisor_demo":"DEMO-REVISOR","evidencia_demo":"DEMO-EVID","data_decisao":"2026-12-28","confirma_simulacao":True}
        self.assertEqual(self.post("/auditorias/decisoes",{**decision,"revisor_demo":"DEMO-AUDITOR"}).status_code,409)
        reviewed=self.post("/auditorias/decisoes",decision)
        self.assertEqual(reviewed.status_code,201)
        self.assertEqual(reviewed.json()["evento"]["estado_novo"],"encerrada")
        for flag in ["acao_autorizada","execucao_operacional","conformidade_certificada","evidencia_verificada_externamente","nc_alterada"]:
            self.assertFalse(reviewed.json()[flag])
        details=self.get("/auditorias/detalhes?codigo=DEMO-AUD-1").json()
        self.assertEqual(details["indicadores"]["conformidade_pct"],80)
        self.assertEqual(details["indicadores"]["vinculos_nc"],1)
        self.assertEqual(self.get("/indicadores?data_referencia=2026-12-29").json()["conformidade_relatorios_encerrados"]["5s"]["conformidade_pct"],80)
        self.assertEqual(len(self.get("/historico").json()["eventos"]),4)
        self.assertEqual(before,self.client.get("/api/v3/nc",headers=self.headers).json())

    def test_validation_and_missing(self):
        bad=self.post("/documentos",{**self.doc,"referencia_conteudo_demo":"private-invalid"})
        self.assertEqual(bad.status_code,422)
        self.assertNotIn("private-invalid",bad.text)
        self.assertEqual(self.get("/auditorias/detalhes?codigo=DEMO-UNKNOWN").status_code,404)
        self.assertEqual(self.get("/documentos?cursor_codigo=DEMO-POP-1").status_code,422)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-31").status_code,422)
        self.assertEqual(self.get("/historico?before=999999999999999999999").status_code,422)

    def test_dashboard_headers_and_links(self):
        page=self.client.get("/auditorias-qualidade")
        self.assertEqual(page.status_code,200)
        self.assertIn("Auditorias e documentos",page.text)
        self.assertEqual(page.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        for path in ["/dashboard","/nao-conformidades"]:
            self.assertIn('href="/auditorias-qualidade"',self.client.get(path).text)
