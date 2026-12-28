import os
import unittest
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.inventory import InventoryStore
from app.production_planning import ProductionStore,Shift,Order
from app.warehouse import WarehouseStore,Location,Receipt,Pick
from test_commercial import client,opportunity,request,ticket,event
from test_production_planning import shift,order
from test_warehouse import location,receipt,pick


class CommercialHTTPTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/"crm.sqlite"
        self.stock=Path(temp.name)/"stock.sqlite"
        self.pcp=Path(temp.name)/"pcp.sqlite"
        self.warehouse=Path(temp.name)/"warehouse.sqlite"
        key="synthetic-"+"x"*40
        env=patch.dict(os.environ,{"QUALITYRPA_CRM_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(self.stock),
            "QUALITYRPA_PRODUCTION_PLAN_PATH":str(self.pcp),"QUALITYRPA_WAREHOUSE_PATH":str(self.warehouse),
            "QUALITYRPA_INTEGRATION_KEY":key})
        env.start()
        self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)
        self.headers={"X-API-Key":key}
        self.root="/api/v3/comercial"

    def post(self,path,payload):
        return self.client.post(self.root+path,json=payload,headers=self.headers)

    def get(self,path):
        return self.client.get(self.root+path,headers=self.headers)

    def ok(self,path,payload):
        result=self.post(path,payload)
        self.assertEqual(result.status_code,201,result.text)
        for flag in ("acao_autorizada","identidades_verificadas","venda_real","pedido_externo_criado","faturamento_real",
                     "cobranca_real","mensagem_enviada","estoque_movimentado","receita_verificada"):
            self.assertFalse(result.json()[flag])
        return result

    def test_auth_and_ledger_isolation(self):
        for headers in ({},{"X-API-Key":"bad"}):
            for path,payload in (("/clientes",client()),("/oportunidades",opportunity()),("/pedidos",request()),
                                 ("/atendimentos",ticket()),("/eventos",event("pedido","DEMO-P1","aprovar","solicitado"))):
                with self.subTest(path=path):
                    self.assertEqual(self.client.post(self.root+path,json=payload,headers=headers).status_code,401)
            for path in ("/resumo","/detalhes?tipo=pedido&codigo=DEMO-P1","/indicadores?data_referencia=2027-01-01","/contexto?ordem=DEMO-OP1"):
                self.assertEqual(self.client.get(self.root+path,headers=headers).status_code,401)
        with patch.dict(os.environ,{"QUALITYRPA_CRM_PATH":""}):
            self.assertEqual(self.get("/resumo").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_CRM_PATH":str(self.stock)}):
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

    def test_end_to_end_and_context_preservation(self):
        pcp=ProductionStore(self.pcp)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        wh=WarehouseStore(self.warehouse)
        wh.location(Location(**location()))
        wh.receive(Receipt(**receipt()))
        wh.pick(Pick(**pick(codigo="DEMO-PICK1")))
        before={p:p.read_bytes() for p in (self.pcp,self.warehouse)}
        self.assertEqual(self.post("/oportunidades",opportunity()).status_code,404)
        self.ok("/clientes",client())
        self.ok("/oportunidades",opportunity())
        self.assertEqual(self.post("/pedidos",request()).status_code,409)
        for state in ("prospeccao","qualificacao","proposta"):
            self.ok("/eventos",event("oportunidade","DEMO-O1","avancar",state))
        self.assertEqual(self.post("/eventos",event("oportunidade","DEMO-O1","ganhar","negociacao")).status_code,409)
        self.ok("/eventos",event("oportunidade","DEMO-O1","ganhar","negociacao","DEMO-REV"))
        r=self.ok("/pedidos",request(data_abertura="2027-01-02")).json()
        self.assertEqual(r["pedido"]["quantidade"],100)
        self.assertEqual(self.post("/pedidos",request(codigo="DEMO-P2",data_abertura="2027-01-02")).status_code,409)
        e=event("pedido","DEMO-P1","aprovar","solicitado","DEMO-REV")
        first=self.ok("/eventos",e)
        self.assertEqual(first.content,self.ok("/eventos",e).content)
        self.assertEqual(self.post("/eventos",{**e,"evidencia_demo":"DEMO-DIFF"}).status_code,409)
        self.ok("/atendimentos",ticket(data_abertura="2027-01-02"))
        for action,state,actor in (("iniciar","aberto","DEMO-RESP"),("resolver","em_atendimento","DEMO-RESP"),
                                   ("encerrar","em_revisao","DEMO-REV")):
            self.ok("/eventos",event("atendimento","DEMO-A1",action,state,actor))
        data=self.get("/contexto?ordem=DEMO-OP1&separacao=DEMO-PICK1")
        self.assertEqual(data.status_code,200)
        self.assertEqual(data.json()["pcp"]["dados"]["demanda"],100)
        self.assertEqual(data.json()["logistica"]["dados"]["quantidade"],30)
        self.assertFalse(data.json()["entrega_confirmada"])
        metric=self.get("/indicadores?data_referencia=2027-01-06").json()
        self.assertEqual((metric["crm_conversao_pct"],metric["crm_sla_pct"]),(100,100))
        self.assertEqual(len(self.get("/detalhes?tipo=atendimento&codigo=DEMO-A1").json()["eventos"]),3)
        self.assertEqual(len(self.get("/resumo").json()["clientes"]),1)
        crm_before=self.path.read_bytes()
        r=self.client.get("/api/v3/gestao/resumo?data_referencia=2027-01-06",headers=self.headers)
        self.assertEqual(r.status_code,200)
        self.assertEqual(r.json()["modulos"]["crm"]["indicadores"]["crm_sla_pct"],100)
        self.assertEqual(crm_before,self.path.read_bytes())
        self.assertEqual(before,{p:p.read_bytes() for p in before})

    def test_safe_validation_and_navigation(self):
        r=self.post("/clientes",client(nome="private-user-data"))
        self.assertEqual(r.status_code,422)
        self.assertNotIn("private-user-data",r.text)
        self.assertEqual(self.get("/indicadores?data_referencia=2027-02-30").status_code,422)
        self.assertEqual(self.get("/detalhes?tipo=pedido&codigo=DEMO-NONE").status_code,404)
        p=self.client.get("/comercial")
        self.assertEqual(p.status_code,200)
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertIn("frame-ancestors 'none'",p.headers["content-security-policy"])
        for word in ("Funil atual","Cadastrar registro","Detalhes e revisão","Contexto industrial somente leitura","SLA"):
            self.assertIn(word,p.text)
        for word in ("localStorage","sessionStorage","innerHTML"):
            self.assertNotIn(word,p.text)
        for url in ("/dashboard","/gestao-empresarial","/pcp","/logistica"):
            self.assertIn("/comercial",self.client.get(url).text)
