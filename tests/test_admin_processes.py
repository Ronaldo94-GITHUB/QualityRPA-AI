import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.admin_processes import AdminStore, Process, Request, Transition, AdminConflict, AdminMissing, automation_reference
from app.automation_workflow import WorkflowStore, WorkflowStart


def process():
    return {"codigo":"DEMO-PROC-1","setor":"DEMO-ADMIN","categoria":"administrativo",
            "prioridade":"normal","sla_dias":5,"confirma_simulacao":True,
            "tarefas":[{"codigo":"DEMO-T1","responsavel_demo":"DEMO-R1","tipo":"conferencia","prazo_dias":1},
                        {"codigo":"DEMO-T2","responsavel_demo":"DEMO-R2","tipo":"registro","prazo_dias":3}]}


def opening(code="DEMO-SOL-1", **kwargs):
    return {"codigo":code,"processo":"DEMO-PROC-1","solicitante_demo":"DEMO-SOLICITANTE",
            "data_abertura":"2026-12-27","confirma_simulacao":True,**kwargs}


def event(acao, estado, ator, **kwargs):
    return {"operacao_id":uuid4().hex,"codigo":"DEMO-SOL-1","acao":acao,"estado_esperado":estado,
            "ator_demo":ator,"evidencia_demo":"DEMO-EVID","data_evento":"2026-12-28",
            "confirma_simulacao":True,**kwargs}


class AdminTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"admin.sqlite"
        self.store=AdminStore(self.path)
        self.store.create_process(Process(**process()))
        self.store.create_request(Request(**opening()))

    def change(self,acao,estado,ator,**kw):
        return self.store.transition(Transition(**event(acao,estado,ator,**kw)))

    def test_synthetic_catalog_and_validation(self):
        p=Process(**process())
        self.assertEqual(self.store.create_process(p),p.model_dump())
        with self.assertRaises(AdminConflict):
            self.store.create_process(Process(**{**process(),"sla_dias":6}))
        for patch in ({"codigo":"real"}, {"confirma_simulacao":False}, {"sla_dias":"5"},
                      {"tarefas":[process()["tarefas"][0]]*2},
                      {"tarefas":list(reversed(process()["tarefas"]))},
                      {"sla_dias":2}, {"descricao":"not allowed"}):
            with self.subTest(patch=patch),self.assertRaises(ValidationError):
                Process(**{**process(),**patch})
        self.assertEqual(self.store.details("DEMO-SOL-1")["prazo"],"2027-01-01")
        with self.assertRaises(AdminConflict):
            self.store.create_request(Request(**opening("DEMO-SOL-2",data_abertura="2100-12-30")))
        with self.assertRaises(AdminMissing):
            self.store.create_request(Request(**opening("DEMO-SOL-2",processo="DEMO-NOT-REGISTERED")))
        graph=self.store.map("DEMO-PROC-1")
        self.assertIn({"de":"DEMO-T1","para":"DEMO-T2","condicao":"seguir"},graph["arestas"])
        self.assertIn({"de":"revisao","para":"rejeitada","condicao":"rejeitar"},graph["arestas"])

    def test_lifecycle_roles_order_and_replay(self):
        for actor in ("DEMO-SOLICITANTE","DEMO-R1"):
            with self.assertRaises(AdminConflict):
                self.change("aprovar","aberta",actor)
        d=Transition(**event("aprovar","aberta","DEMO-APROVADOR"))
        a=self.store.transition(d)
        self.assertEqual(AdminStore(self.path).transition(d),a)
        with self.assertRaises(AdminConflict):
            self.store.transition(d.model_copy(update={"evidencia_demo":"DEMO-EVID-2"}))
        with self.assertRaises(AdminConflict):
            self.change("concluir_tarefa","em_execucao","DEMO-R2",tarefa="DEMO-T2")
        with self.assertRaises(AdminConflict):
            self.change("concluir_tarefa","em_execucao","DEMO-R2",tarefa="DEMO-T1")
        with self.assertRaises(AdminConflict):
            self.change("concluir_tarefa","em_execucao","DEMO-R1",tarefa="DEMO-T1",data_evento="2026-12-27")
        self.change("concluir_tarefa","em_execucao","DEMO-R1",tarefa="DEMO-T1")
        self.change("concluir_tarefa","em_execucao","DEMO-R2",tarefa="DEMO-T2",data_evento="2026-12-30")
        for actor in ("DEMO-APROVADOR","DEMO-R2","DEMO-SOLICITANTE"):
            with self.assertRaises(AdminConflict):
                self.change("aprovar_final","em_revisao",actor,data_evento="2026-12-30")
        self.change("aprovar_final","em_revisao","DEMO-REVISOR",data_evento="2027-01-02")
        self.assertEqual(self.store.details("DEMO-SOL-1")["status"],"concluida")
        with self.assertRaises(AdminConflict):
            self.change("cancelar","concluida","DEMO-SOLICITANTE",data_evento="2027-01-03")
        page=self.store.history("DEMO-SOL-1",limit=2)
        second=self.store.history("DEMO-SOL-1",before=page["proximo_cursor"],limit=2)
        self.assertEqual([r["sequencia"] for r in page["eventos"]+second["eventos"]],[4,3,2,1])
        self.assertIsNone(second["proximo_cursor"])
        self.assertEqual(self.store.indicators("2027-01-01")["estados"]["em_revisao"],1)
        self.assertEqual(self.store.indicators("2027-01-03")["concluidas_atrasadas"],1)
        self.assertEqual(self.store.indicators("2027-01-03")["sla_pct"],0)

    def test_terminal_and_as_of(self):
        self.change("rejeitar","aberta","DEMO-REVISOR")
        self.store.create_request(Request(**opening("DEMO-SOL-2")))
        self.store.create_request(Request(**opening("DEMO-SOL-3",data_abertura="2027-02-01")))
        self.store.transition(Transition(**event("cancelar","aberta","DEMO-SOLICITANTE",codigo="DEMO-SOL-2")))
        self.assertEqual(self.store.indicators("2026-12-27")["estados"]["aberta"],2)
        m=self.store.indicators("2027-01-10")
        self.assertEqual(m["estados"]["rejeitada"],1)
        self.assertEqual(m["estados"]["cancelada"],1)
        self.assertIsNone(m["sla_pct"])
        self.assertEqual(m["abertas_atrasadas"],0)
        self.assertEqual(m["total"],2)

    def test_concurrent_approval_and_replay(self):
        d=Transition(**event("aprovar","aberta","DEMO-APROVADOR"))
        def attempt(data):
            try:
                return AdminStore(self.path).transition(data)
            except AdminConflict:
                return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies=list(pool.map(attempt,[d,d,d,Transition(**event("aprovar","aberta","DEMO-OTHER"))]))
        # One distinct operation can win; if identical wins, every replay is identical.
        success=[r for r in replies if r]
        self.assertTrue(success)
        self.assertEqual(len({r["operacao_id"] for r in success}),1)
        self.assertEqual(len(self.store.history("DEMO-SOL-1")["eventos"]),1)

    def test_foreign_database_and_read_only_reference(self):
        path=Path(self.tmp.name)/"automation.sqlite"
        store=WorkflowStore(path,clock=lambda:100)
        workflow=store.start(WorkflowStart(request_id="demo",ttl_seconds=10,ocorrencia={
            "setor":"Producao","tipo_ocorrencia":"Defeito","descricao":"Defeito sintetico"}))
        snapshot=path.read_bytes()
        with self.assertRaises(sqlite3.Error):
            AdminStore(path)
        self.assertEqual(automation_reference(path,workflow,clock=lambda:101)["status"],"pending")
        self.assertEqual(automation_reference(path,workflow,clock=lambda:110)["status"],"expired")
        with self.assertRaises(AdminMissing):
            automation_reference(path,"0"*32)
        self.assertEqual(path.read_bytes(),snapshot)
        missing=Path(self.tmp.name)/"missing.sqlite"
        with self.assertRaises(sqlite3.Error):
            automation_reference(missing,workflow)
        self.assertFalse(missing.exists())

    def test_overdue_active_boundary(self):
        self.assertEqual(self.store.indicators("2027-01-01")["abertas_atrasadas"],0)
        self.assertEqual(self.store.indicators("2027-01-02")["abertas_atrasadas"],1)
        self.assertEqual(self.store.indicators("2026-12-26")["total"],0)
