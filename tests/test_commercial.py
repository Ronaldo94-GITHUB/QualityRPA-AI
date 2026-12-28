import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.commercial import (CommercialStore,CommercialConflict,CommercialMissing,Client,Opportunity,
    CommercialRequest,Ticket,Event,context)
from app.production_planning import ProductionStore,Shift,Order
from app.warehouse import WarehouseStore,Location,Receipt,Pick
from app.inventory import InventoryStore
from test_production_planning import shift,order
from test_warehouse import location,receipt,pick


def client(**kw):
    return {"codigo":"DEMO-C1","segmento":"industria","porte":"medio","confirma_simulacao":True,**kw}


def dated(code,**kw):
    return {"codigo":code,"responsavel_demo":"DEMO-RESP","data_abertura":"2027-01-01",
            "prazo":"2027-01-05","confirma_simulacao":True,**kw}


def opportunity(**kw):
    return {**dated("DEMO-O1"),"cliente":"DEMO-C1","produto_demo":"DEMO-PROD","quantidade":100,
            "valor_estimado_centavos":100000,"origem":"indicacao",**kw}


def request(**kw):
    return {**dated("DEMO-P1"),"oportunidade":"DEMO-O1","ordem_pcp_demo":"DEMO-OP1","separacao_demo":"DEMO-PICK1",**kw}


def ticket(**kw):
    return {**dated("DEMO-A1"),"cliente":"DEMO-C1","pedido":"DEMO-P1","categoria":"suporte","prioridade":"normal",**kw}


def event(tipo,code,action,state,actor="DEMO-RESP",**kw):
    return {"tipo":tipo,"codigo":code,"acao":action,"estado_esperado":state,"ator_demo":actor,
            "data_evento":"2027-01-02","operacao_id":uuid4().hex,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class CommercialTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.path=self.folder/"crm.sqlite"
        self.store=CommercialStore(self.path)

    def transition(self,*args,**kw):
        return self.store.event(Event(**event(*args,**kw)))

    def pipeline(self,code="DEMO-O1",decision="ganhar"):
        self.store.create(Opportunity(**opportunity(codigo=code)))
        for state in ("prospeccao","qualificacao","proposta"):
            self.transition("oportunidade",code,"avancar",state)
        return self.transition("oportunidade",code,decision,"negociacao","DEMO-REV")

    def approved(self):
        self.store.create(Client(**client()))
        self.pipeline()
        self.store.create(CommercialRequest(**request(data_abertura="2027-01-02")))
        self.transition("pedido","DEMO-P1","aprovar","solicitado","DEMO-REV")

    def test_invalid_and_private_fields(self):
        for model,p in ((Client,client(codigo="REAL-CLIENT")),(Client,client(email="private@example.invalid")),
                        (Client,client(confirma_simulacao=False)),(Opportunity,opportunity(quantidade=True)),
                        (Opportunity,opportunity(valor_estimado_centavos=3.5)),(Opportunity,opportunity(valor_estimado_centavos=-1)),
                        (Opportunity,opportunity(data_abertura="2027-02-30")),(Opportunity,opportunity(prazo="2026-12-31")),
                        (Ticket,ticket(prioridade="invalid")),(Ticket,ticket(descricao="private free text")),
                        (CommercialRequest,request(separacao_demo="invalid")),
                        (Event,event("pedido","DEMO-P1","aprovar","solicitado",data_evento="2027-02-30"))):
            with self.subTest(model=model.__name__,keys=list(p)):
                with self.assertRaises(ValidationError):
                    model(**p)

    def test_client_and_opportunity_immutability(self):
        with self.assertRaises(CommercialMissing):
            self.store.create(Opportunity(**opportunity()))
        c=Client(**client())
        self.assertEqual(self.store.create(c),self.store.create(c))
        with self.assertRaises(CommercialConflict):
            self.store.create(Client(**client(porte="grande")))
        op=Opportunity(**opportunity())
        before=self.store.create(op)
        self.assertEqual(before,self.store.create(op))
        with self.assertRaises(CommercialConflict):
            self.store.create(Opportunity(**opportunity(quantidade=99)))
        self.assertEqual(before["status"],"prospeccao")

    def test_pipeline_and_idempotency(self):
        self.store.create(Client(**client()))
        self.store.create(Opportunity(**opportunity()))
        for action,state,actor in (("ganhar","prospeccao","DEMO-REV"),("avancar","prospeccao","DEMO-REV"),
                                   ("avancar","qualificacao","DEMO-RESP")):
            with self.assertRaises(CommercialConflict):
                self.transition("oportunidade","DEMO-O1",action,state,actor)
        submission=Event(**event("oportunidade","DEMO-O1","avancar","prospeccao"))
        e=self.store.event(submission)
        self.assertEqual(e["estado_novo"],"qualificacao")
        for state in ("qualificacao","proposta"):
            self.transition("oportunidade","DEMO-O1","avancar",state)
        with self.assertRaises(CommercialConflict):
            self.transition("oportunidade","DEMO-O1","ganhar","negociacao")
        self.assertEqual(self.transition("oportunidade","DEMO-O1","ganhar","negociacao","DEMO-REV")["estado_novo"],"ganha")
        self.assertEqual(CommercialStore(self.path).event(submission),e)
        with self.assertRaises(CommercialConflict):
            self.store.event(submission.model_copy(update={"evidencia_demo":"DEMO-X"}))
        self.assertEqual(len(self.store.detail("oportunidade","DEMO-O1")["eventos"]),4)
        self.assertEqual(self.store.indicators("2027-01-06")["crm_conversao_pct"],100)
        self.assertEqual(self.store.create(Opportunity(**opportunity()))["status"],"ganha")

    def test_requests_won_only_and_reviewer(self):
        self.store.create(Client(**client()))
        self.store.create(Opportunity(**opportunity(codigo="DEMO-O2")))
        with self.assertRaises(CommercialConflict):
            self.store.create(CommercialRequest(**request(oportunidade="DEMO-O2")))
        self.pipeline()
        with self.assertRaises(CommercialConflict):
            self.store.create(CommercialRequest(**request()))
        req=CommercialRequest(**request(data_abertura="2027-01-02"))
        r=self.store.create(req)
        self.assertEqual((r["cliente"],r["produto_demo"],r["quantidade"]),("DEMO-C1","DEMO-PROD",100))
        self.assertEqual(self.store.create(req),r)
        with self.assertRaises(CommercialConflict):
            self.store.create(CommercialRequest(**request(codigo="DEMO-P2",data_abertura="2027-01-02")))
        with self.assertRaises(CommercialConflict):
            self.transition("pedido","DEMO-P1","aprovar","solicitado")
        self.transition("pedido","DEMO-P1","aprovar","solicitado","DEMO-REV")
        with self.assertRaises(CommercialConflict):
            self.transition("pedido","DEMO-P1","cancelar","aprovado_simulacao")

    def test_ticket_link_and_sla(self):
        self.approved()
        self.store.create(Client(**client(codigo="DEMO-C2")))
        with self.assertRaises(CommercialConflict):
            self.store.create(Ticket(**ticket(cliente="DEMO-C2",data_abertura="2027-01-02")))
        with self.assertRaises(CommercialConflict):
            self.store.create(Ticket(**ticket()))
        for code,date in (("DEMO-A1","2027-01-05"),("DEMO-A2","2027-01-06")):
            self.store.create(Ticket(**ticket(codigo=code,data_abertura="2027-01-02")))
            self.transition("atendimento",code,"iniciar","aberto")
            self.transition("atendimento",code,"resolver","em_atendimento")
            with self.assertRaises(CommercialConflict):
                self.transition("atendimento",code,"encerrar","em_revisao")
            self.transition("atendimento",code,"devolver","em_revisao","DEMO-REV")
            self.transition("atendimento",code,"resolver","em_atendimento")
            self.transition("atendimento",code,"encerrar","em_revisao","DEMO-REV",data_evento=date)
        self.store.create(Ticket(**ticket(codigo="DEMO-A3",pedido=None)))
        self.transition("atendimento","DEMO-A3","cancelar","aberto")
        self.store.create(Ticket(**ticket(codigo="DEMO-A4",pedido=None)))
        m=self.store.indicators("2027-01-07")
        self.assertEqual((m["crm_sla_pct"],m["crm_atendimentos_encerrados"],m["crm_atendimentos_cancelados"],m["crm_atendimentos_atrasados"]),(50,2,1,1))

    def test_conversao_and_deadline_denominators(self):
        self.store.create(Client(**client()))
        self.assertIsNone(self.store.indicators("2027-01-07")["crm_conversao_pct"])
        self.assertIsNone(self.store.indicators("2027-01-07")["crm_sla_pct"])
        self.pipeline()
        self.pipeline("DEMO-O2","perder")
        for code in ("DEMO-O3","DEMO-O4"):
            self.store.create(Opportunity(**opportunity(codigo=code)))
        self.transition("oportunidade","DEMO-O3","cancelar","prospeccao")
        m=self.store.indicators("2027-01-07")
        self.assertEqual((m["crm_conversao_pct"],m["crm_oportunidades_atrasadas"]),(50,1))
        self.assertEqual(self.store.indicators("2027-01-05")["crm_oportunidades_atrasadas"],0)
        self.assertFalse(any("centavos" in k for k in m))

    def test_concurrency_and_monotonic_dates(self):
        self.store.create(Client(**client()))
        self.store.create(Opportunity(**opportunity()))
        e=[Event(**event("oportunidade","DEMO-O1","avancar","prospeccao",data_evento="2027-01-03")) for _ in range(2)]
        def call(d):
            try:
                return self.store.event(d)
            except CommercialConflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(call,e))
        self.assertEqual(sum(r is not None for r in result),1)
        accepted=e[next(i for i,r in enumerate(result) if r is not None)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=list(pool.map(call,[accepted,accepted]))
        self.assertEqual(a,b)
        with self.assertRaises(CommercialConflict):
            self.transition("oportunidade","DEMO-O1","avancar","qualificacao")
        self.assertEqual(len(self.store.detail("oportunidade","DEMO-O1")["eventos"]),1)

    def test_context_read_only_and_foreign_database(self):
        pcp_path=self.folder/"pcp.sqlite"
        pcp=ProductionStore(pcp_path)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        warehouse_path=self.folder/"warehouse.sqlite"
        wh=WarehouseStore(warehouse_path)
        wh.location(Location(**location()))
        wh.receive(Receipt(**receipt()))
        wh.pick(Pick(**pick(codigo="DEMO-PICK1")))
        foreign=self.folder/"stock.sqlite"
        InventoryStore(foreign)
        before={p:p.read_bytes() for p in (pcp_path,warehouse_path,foreign)}
        with self.assertRaises(sqlite3.DatabaseError):
            CommercialStore(foreign)
        env={"QUALITYRPA_PRODUCTION_PLAN_PATH":str(pcp_path),"QUALITYRPA_WAREHOUSE_PATH":str(warehouse_path),
             "QUALITYRPA_CRM_PATH":str(self.path)}
        r=context("DEMO-OP1","DEMO-PICK1",env)
        self.assertEqual(r["pcp"]["dados"]["demanda"],100)
        self.assertEqual(r["logistica"]["dados"]["quantidade"],30)
        self.assertFalse(r["entrega_confirmada"])
        self.assertEqual(context(None,None,env)["pcp"]["status"],"nao_solicitada")
        env["QUALITYRPA_CRM_PATH"]=str(warehouse_path)
        self.assertEqual(context(None,"DEMO-PICK1",env)["logistica"]["status"],"colisao_de_caminho")
        self.assertEqual(before,{p:p.read_bytes() for p in before})
