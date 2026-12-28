import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.inventory import InventoryStore
from app.quality_audits import (QualityAuditStore, DocumentRevision, DocumentDecision, AuditPlan, AuditSubmission,
    AuditDecision, Finding, SGQConflict, SGQMissing, CHECKLISTS)


class QualityAuditTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"sgq.sqlite"
        self.store=QualityAuditStore(self.path)

    def doc(self,rev=1,**kw):
        return DocumentRevision(**{"codigo":"DEMO-POP-1","revisao":rev,"tipo":"pop","setor":"DEMO-SETOR",
            "autor_demo":"DEMO-AUTOR","referencia_conteudo_demo":f"DEMO-CONTEUDO-{rev}",
            "data_elaboracao":"2026-12-27","confirma_simulacao":True,**kw})

    def doc_decision(self,rev=1,action="aprovar",expected="rascunho",**kw):
        return DocumentDecision(**{"operacao_id":uuid4().hex,"codigo":"DEMO-POP-1","revisao":rev,
            "estado_esperado":expected,"acao":action,"revisor_demo":"DEMO-REVISOR",
            "evidencia_demo":"DEMO-EVID","data_decisao":"2026-12-27","confirma_simulacao":True,**kw})

    def plan(self,kind="5s",**kw):
        return AuditPlan(**{"codigo":"DEMO-AUD-1","tipo":kind,"setor":"DEMO-SETOR",
            "auditor_demo":"DEMO-AUDITOR","data_planejada":"2026-12-28","confirma_simulacao":True,**kw})

    def submit(self,kind="5s",**kw):
        return AuditSubmission(**{"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","auditor_demo":"DEMO-AUDITOR",
            "data_inspecao":"2026-12-28","confirma_simulacao":True,
            "itens":[{"item":name,"resultado":"conforme" if i else "nao_conforme",
                      "evidencia_demo":f"DEMO-EVID-{i}"} for i,(name,_) in enumerate(CHECKLISTS[kind])],**kw})

    def review(self,action="aprovar_relatorio",expected="em_revisao",**kw):
        return AuditDecision(**{"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","estado_esperado":expected,
            "acao":action,"revisor_demo":"DEMO-REVISOR","evidencia_demo":"DEMO-RELATORIO",
            "data_decisao":"2026-12-28","confirma_simulacao":True,**kw})

    def test_document_revision_and_immutable_audit_snapshot(self):
        first=self.store.document_create(self.doc())
        self.assertEqual(self.store.document_create(self.doc()),first)
        with self.assertRaises(SGQConflict):
            self.store.document_create(self.doc(2))
        event=self.doc_decision()
        approved=self.store.document_decide(event)
        self.assertEqual(self.store.document_decide(event),approved)
        self.store.audit_create(self.plan(documento="DEMO-POP-1",revisao_documento=1))
        self.store.document_create(self.doc(2))
        self.store.document_decide(self.doc_decision(2))
        rows=self.store.list_documents()["documentos"]
        self.assertEqual([(r["revisao"],r["status"]) for r in rows],[(2,"vigente"),(1,"substituida")])
        audit=self.store.audit_details("DEMO-AUD-1")["auditoria"]
        self.assertEqual(audit["referencia_documento_demo"],"DEMO-CONTEUDO-1")
        self.assertEqual(audit["revisao_documento"],1)
        with self.assertRaises(SGQConflict):
            self.store.audit_create(self.plan(codigo="DEMO-AUD-2",documento="DEMO-POP-1",revisao_documento=1))
        self.assertEqual(QualityAuditStore(self.path).list_documents(status="vigente")["documentos"][0]["revisao"],2)

    def test_document_review_and_sequences(self):
        with self.assertRaises(SGQConflict):
            self.store.document_create(self.doc(2))
        self.store.document_create(self.doc())
        with self.assertRaises(SGQConflict):
            self.store.document_decide(self.doc_decision(revisor_demo="DEMO-AUTOR"))
        with self.assertRaises(SGQConflict):
            self.store.document_decide(self.doc_decision(data_decisao="2026-12-26"))
        self.store.document_decide(self.doc_decision(action="rejeitar"))
        with self.assertRaises(SGQConflict):
            self.store.document_create(self.doc(2,tipo="politica"))
        self.store.document_create(self.doc(2))
        self.store.document_decide(self.doc_decision(2))
        self.assertEqual(self.store.document_decide(self.doc_decision(2,"tornar_obsoleta","vigente"))["estado_novo"],"obsoleta")
        self.assertEqual(self.store.list_documents(status="vigente")["documentos"],[])
        self.store.document_create(self.doc(3))
        self.store.document_decide(self.doc_decision(3))
        self.assertEqual(len(self.store.list_documents(status="vigente")["documentos"]),1)

    def test_document_cursor_and_state_conflict(self):
        for i in range(1,4):
            self.store.document_create(self.doc(codigo=f"DEMO-POP-{i}"))
        p=self.store.list_documents(limit=2)
        self.assertEqual(len(p["documentos"]),2)
        c=p["proxima_pagina"]
        q=self.store.list_documents(before=(c["codigo"],c["revisao"]),limit=2)
        self.assertEqual([d["codigo"] for d in q["documentos"]],["DEMO-POP-3"])
        with self.assertRaises(SGQConflict):
            self.store.document_create(self.doc(referencia_conteudo_demo="DEMO-OTHER"))

    def test_5s_full_lifecycle_and_scores(self):
        first=self.store.audit_create(self.plan())
        self.assertEqual(first,self.store.audit_create(self.plan()))
        self.assertEqual(len(first["checklist"]),5)
        data=self.submit()
        event=self.store.audit_submit(data)
        self.assertEqual(event["estado_novo"],"em_revisao")
        self.assertEqual(self.store.audit_submit(data.model_copy(update={"itens":list(reversed(data.itens))})),event)
        self.assertEqual(self.store.indicators("2027-01-01")["conformidade_relatorios_encerrados"]["5s"]["conformidade_pct"],None)
        with self.assertRaises(SGQConflict):
            self.store.audit_decide(self.review(revisor_demo="DEMO-AUDITOR"))
        review=self.review()
        result=self.store.audit_decide(review)
        self.assertEqual(self.store.audit_decide(review),result)
        self.assertEqual(result["estado_novo"],"encerrada")
        score=self.store.audit_details("DEMO-AUD-1")["indicadores"]
        self.assertEqual((score["conformidade_pct"],score["nao_conformes"]),(80,1))
        summary=self.store.indicators("2027-01-01")["conformidade_relatorios_encerrados"]
        self.assertEqual(summary["5s"]["conformidade_pct"],80)
        self.assertIsNone(summary["interna"]["conformidade_pct"])

    def test_checklist_and_na_validation(self):
        self.store.audit_create(self.plan())
        data=self.submit()
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(data.model_copy(update={"itens":data.itens[:-1]}))
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(data.model_copy(update={"itens":[data.itens[0].model_copy(update={"resultado":"nao_aplicavel"}),*data.itens[1:]]}))
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(data.model_copy(update={"auditor_demo":"DEMO-OTHER"}))
        self.store.audit_create(self.plan("interna",codigo="DEMO-AUD-2"))
        internal=self.submit("interna",codigo="DEMO-AUD-2")
        all_na=[x.model_copy(update={"resultado":"nao_aplicavel"}) for x in internal.itens]
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(internal.model_copy(update={"itens":all_na}))
        items=[internal.itens[0].model_copy(update={"resultado":"nao_aplicavel"}),*internal.itens[1:]]
        self.store.audit_submit(internal.model_copy(update={"itens":items}))
        self.store.audit_decide(self.review(codigo="DEMO-AUD-2"))
        result=self.store.audit_details("DEMO-AUD-2")["indicadores"]
        self.assertEqual((result["conformidade_pct"],result["aplicaveis"],result["nao_aplicaveis"]),(100,5,1))

    def test_nc_links_read_only_scope(self):
        self.store.audit_create(self.plan())
        data=self.submit()
        data=data.model_copy(update={"itens":[data.itens[0].model_copy(update={"nc_codigo":"DEMO-NC-1"}),*data.itens[1:]]})
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(data)
        with self.assertRaises(SGQMissing):
            self.store.audit_submit(data,lambda:[])
        with self.assertRaises(SGQConflict):
            self.store.audit_submit(data,lambda:[{"codigo":"DEMO-NC-1","setor":"DEMO-OTHER"}])
        ncs=[{"codigo":"DEMO-NC-1","setor":"DEMO-SETOR","status":"aberta"}]
        self.store.audit_submit(data,lambda:ncs)
        self.store.audit_decide(self.review())
        self.assertEqual(ncs[0]["status"],"aberta")
        self.assertEqual(self.store.audit_details("DEMO-AUD-1")["indicadores"]["vinculos_nc"],1)

    def test_rejected_reports_excluded_and_history(self):
        self.store.audit_create(self.plan())
        self.assertEqual(self.store.indicators("2027-01-01")["auditorias_planejadas_atrasadas"],1)
        self.store.audit_submit(self.submit())
        self.store.audit_decide(self.review("rejeitar_relatorio"))
        self.assertEqual(self.store.indicators("2027-01-01")["conformidade_relatorios_encerrados"]["5s"]["auditorias_encerradas"],0)
        with self.assertRaises(SGQConflict):
            self.store.audit_decide(self.review())
        first=self.store.history(entity="auditoria",limit=1)
        self.assertEqual(len(first["eventos"]),1)
        self.assertEqual(len(self.store.history(before=first["proxima_pagina"])["eventos"]),1)

    def test_concurrent_document_approval_and_rejection(self):
        self.store.document_create(self.doc())
        def attempt(data):
            try:
                self.store.document_decide(data)
                return True
            except SGQConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,[self.doc_decision(),self.doc_decision(action="rejeitar")])),1)
        self.assertEqual(len(self.store.history()["eventos"]),1)

    def test_concurrent_audit_decisions_and_id_reuse(self):
        self.store.audit_create(self.plan())
        self.store.audit_submit(self.submit())
        def attempt(data):
            try:
                self.store.audit_decide(data)
                return True
            except SGQConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sum(pool.map(attempt,[self.review(),self.review("rejeitar_relatorio")])),1)
        e=self.store.history()["eventos"][0]
        data=AuditDecision.model_validate(e["dados"])
        with self.assertRaises(SGQConflict):
            self.store.audit_decide(data.model_copy(update={"evidencia_demo":"DEMO-OTHER"}))

    def test_validation_and_wrong_database(self):
        for kw in ({"codigo":"private-invalid"},{"confirma_simulacao":False},{"revisao":True},{"data_elaboracao":"2026-02-31"}):
            with self.subTest(kw=kw),self.assertRaises(ValidationError):
                DocumentRevision.model_validate({**self.doc().model_dump(),**kw})
        with self.assertRaises(ValidationError):
            self.plan(documento="DEMO-POP-1")
        with self.assertRaises(ValidationError):
            Finding(item="limpeza",resultado="conforme",evidencia_demo="DEMO-EVID",nc_codigo="DEMO-NC-1")
        data=self.submit()
        with self.assertRaises(ValidationError):
            AuditSubmission.model_validate({**data.model_dump(),"itens":[data.itens[0].model_dump()]*5})
        path=Path(self.tmp.name)/"stock.sqlite"
        InventoryStore(path)
        with self.assertRaises(sqlite3.DatabaseError):
            QualityAuditStore(path)
