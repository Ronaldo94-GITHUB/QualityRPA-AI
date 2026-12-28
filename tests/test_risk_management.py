import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.risk_management import RiskStore,RiskConflict,RiskMissing,Risk,Mitigation,Incident,Continuity,Event,assessment,context
from app.production_planning import ProductionStore,Shift,Order
from app.inventory import InventoryStore
from test_production_planning import shift,order


def dates(code,**kw):
    return {"codigo":code,"responsavel_demo":"DEMO-RESP","data_abertura":"2027-01-01","prazo":"2027-01-05",
            "confirma_simulacao":True,**kw}


def risk(**kw):
    return {**dates("DEMO-R1"),"processo_demo":"DEMO-PROC","categoria":"operacional","probabilidade":4,"impacto":5,**kw}


def mitigation(**kw):
    return {**dates("DEMO-M1"),"risco":"DEMO-R1","estrategia":"reduzir","controle_demo":"DEMO-CTRL",**kw}


def incident(**kw):
    return {**dates("DEMO-I1"),"risco":"DEMO-R1","categoria":"falha_processo","impacto_declarado":4,**kw}


def continuity(**kw):
    return {**dates("DEMO-C1"),"risco":"DEMO-R1","cenario_demo":"DEMO-CEN","procedimento_demo":"DEMO-PROC",
            "rto_objetivo_min":120,"rpo_objetivo_min":30,**kw}


def event(kind,code,action,state,actor="DEMO-RESP",**kw):
    return {"tipo":kind,"codigo":code,"acao":action,"estado_esperado":state,"ator_demo":actor,
            "data_evento":"2027-01-02","operacao_id":uuid4().hex,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class RiskTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.path=self.folder/"risk.sqlite"
        self.store=RiskStore(self.path)

    def transition(self,*args,**kw):
        return self.store.event(Event(**event(*args,**kw)))

    def mitigation_review(self,code="DEMO-M1"):
        self.transition("mitigacao",code,"iniciar","planejado")
        self.transition("mitigacao",code,"submeter","em_simulacao")
        self.transition("mitigacao",code,"aprovar","em_revisao","DEMO-REV")

    def review_risk(self):
        self.store.create(Risk(**risk()))
        self.store.create(Mitigation(**mitigation()))
        self.transition("risco","DEMO-R1","iniciar","identificado")
        self.mitigation_review()
        self.transition("risco","DEMO-R1","submeter","em_tratamento",probabilidade_residual=2,impacto_residual=3)
        self.transition("risco","DEMO-R1","aprovar","em_revisao","DEMO-REV")

    def test_matrix_all_cells(self):
        for p in range(1,6):
            for i in range(1,6):
                with self.subTest(p=p,i=i):
                    score=p*i
                    level="baixo" if score<=4 else "moderado" if score<=9 else "alto" if score<=16 else "critico"
                    self.assertEqual(assessment(p,i),{"probabilidade":p,"impacto":i,"pontuacao":score,"nivel":level})
                    self.store.create(Risk(**risk(codigo=f"DEMO-R{p}{i}",probabilidade=p,impacto=i)))
        m=self.store.indicators("2027-01-05")
        self.assertEqual(m["riscos_ativos"],25)
        self.assertEqual(sum(m[f"matriz_p{p}_i{i}"] for p in range(1,6) for i in range(1,6)),25)
        self.assertEqual(sum(m["riscos_"+k] for k in ("baixos","moderados","altos","criticos")),25)
        self.assertEqual(m["riscos_revisoes_atrasadas"],0)

    def test_validation_strict(self):
        for model,payload in ((Risk,risk(codigo="REAL")),(Risk,risk(probabilidade=True)),(Risk,risk(impacto=6)),
            (Risk,risk(probabilidade=0)),(Risk,risk(probabilidade="3")),(Risk,risk(confirma_simulacao=False)),
            (Risk,risk(descricao="private data")),(Risk,risk(prazo="2026-12-31")),(Risk,risk(data_abertura="2027-02-30")),
            (Mitigation,mitigation(estrategia="other")),(Continuity,continuity(rto_objetivo_min=0)),
            (Continuity,continuity(rpo_objetivo_min=-1)),(Incident,incident(impacto_declarado=0)),
            (Event,event("risco","DEMO-R1","submeter","em_tratamento",probabilidade_residual=2)),
            (Event,event("continuidade","DEMO-C1","submeter","em_simulacao",rto_exercicio_min=10)),
            (Event,event("incidente","DEMO-I1","submeter","em_analise",rpo_exercicio_min=0)),
            (Event,event("risco","DEMO-R1","iniciar","identificado",impacto_residual=1))):
            with self.subTest(model=model.__name__,keys=list(payload)):
                with self.assertRaises(ValidationError):
                    model(**payload)

    def test_creation_immutable_and_parent(self):
        with self.assertRaises(RiskMissing):
            self.store.create(Mitigation(**mitigation()))
        r=Risk(**risk())
        first=self.store.create(r)
        self.assertEqual(first,self.store.create(r))
        with self.assertRaises(RiskConflict):
            self.store.create(Risk(**risk(impacto=1)))
        self.store.create(Mitigation(**mitigation()))
        with self.assertRaises(RiskConflict):
            self.transition("risco","DEMO-R1","cancelar","identificado")
        with self.assertRaises(RiskConflict):
            self.store.create(Incident(**incident(data_abertura="2026-12-31")))
        self.assertEqual(first["inerente"]["pontuacao"],20)

    def test_residual_requires_reviewed_mitigation(self):
        self.store.create(Risk(**risk()))
        self.store.create(Mitigation(**mitigation()))
        self.transition("risco","DEMO-R1","iniciar","identificado")
        extras={"probabilidade_residual":2,"impacto_residual":3}
        with self.assertRaises(RiskConflict):
            self.transition("risco","DEMO-R1","submeter","em_tratamento",**extras)
        self.mitigation_review()
        self.store.create(Mitigation(**mitigation(codigo="DEMO-M2",data_abertura="2027-01-02")))
        with self.assertRaises(RiskConflict):
            self.transition("risco","DEMO-R1","submeter","em_tratamento",**extras)
        self.transition("mitigacao","DEMO-M2","cancelar","planejado")
        self.transition("risco","DEMO-R1","submeter","em_tratamento",**extras)
        self.assertEqual(self.store.indicators("2027-01-06")["riscos_criticos"],1)
        with self.assertRaises(RiskConflict):
            self.transition("risco","DEMO-R1","aprovar","em_revisao")
        self.transition("risco","DEMO-R1","devolver","em_revisao","DEMO-REV")
        self.assertIsNone(self.store.detail("risco","DEMO-R1")["registro"]["residual_pendente"])
        self.transition("risco","DEMO-R1","submeter","em_tratamento",**extras)
        e=Event(**event("risco","DEMO-R1","aprovar","em_revisao","DEMO-REV"))
        reviewed=self.store.event(e)
        self.assertEqual(reviewed["residual_revisado"]["pontuacao"],6)
        self.assertEqual(RiskStore(self.path).event(e),reviewed)
        with self.assertRaises(RiskConflict):
            self.store.event(e.model_copy(update={"evidencia_demo":"DEMO-OTHER"}))
        m=self.store.indicators("2027-01-06")
        self.assertEqual((m["matriz_p2_i3"],m["riscos_moderados"],m["riscos_criticos"],m["riscos_revisoes_atrasadas"]),(1,1,0,0))
        self.transition("risco","DEMO-R1","reabrir","monitorado")
        self.assertEqual(self.store.indicators("2027-01-06")["matriz_p4_i5"],1)
        self.assertIsNone(self.store.detail("risco","DEMO-R1")["registro"]["residual_revisado"])

    def test_residual_may_increase(self):
        self.store.create(Risk(**risk(probabilidade=1,impacto=1)))
        self.store.create(Mitigation(**mitigation()))
        self.transition("risco","DEMO-R1","iniciar","identificado")
        self.mitigation_review()
        self.transition("risco","DEMO-R1","submeter","em_tratamento",probabilidade_residual=5,impacto_residual=5)
        self.transition("risco","DEMO-R1","aprovar","em_revisao","DEMO-REV")
        self.assertEqual(self.store.indicators("2027-01-06")["riscos_criticos"],1)

    def test_incident_review_dates_and_cancellation(self):
        self.store.create(Risk(**risk()))
        self.store.create(Incident(**incident()))
        self.transition("incidente","DEMO-I1","iniciar","aberto",data_evento="2027-01-03")
        with self.assertRaises(RiskConflict):
            self.transition("incidente","DEMO-I1","submeter","em_analise")
        self.transition("incidente","DEMO-I1","submeter","em_analise",data_evento="2027-01-03")
        with self.assertRaises(RiskConflict):
            self.transition("incidente","DEMO-I1","aprovar","em_revisao",data_evento="2027-01-03")
        self.transition("incidente","DEMO-I1","aprovar","em_revisao","DEMO-REV",data_evento="2027-01-06")
        self.store.create(Incident(**incident(codigo="DEMO-I2")))
        self.transition("incidente","DEMO-I2","cancelar","aberto")
        self.store.create(Incident(**incident(codigo="DEMO-I3")))
        m=self.store.indicators("2027-01-07")
        self.assertEqual((m["incidentes_total"],m["incidentes_encerrados"],m["incidentes_abertos"],m["incidentes_atrasados"]),(3,1,1,1))

    def test_continuity_both_objectives_required(self):
        self.store.create(Risk(**risk()))
        self.assertIsNone(self.store.indicators("2027-01-06")["continuidade_metas_pct"])
        for code,rto,rpo in (("DEMO-C1",120,30),("DEMO-C2",121,30),("DEMO-C3",0,31),("DEMO-C4",0,0)):
            self.store.create(Continuity(**continuity(codigo=code)))
            self.transition("continuidade",code,"iniciar","planejado")
            self.transition("continuidade",code,"submeter","em_simulacao",rto_exercicio_min=rto,rpo_exercicio_min=rpo)
            with self.assertRaises(RiskConflict):
                self.transition("continuidade",code,"aprovar","em_revisao")
            self.transition("continuidade",code,"aprovar","em_revisao","DEMO-REV")
        m=self.store.indicators("2027-01-06")
        self.assertEqual((m["continuidade_exercicios_revisados"],m["continuidade_metas_atingidas"],m["continuidade_metas_pct"]),(4,2,50))

    def test_concurrent_transitions(self):
        self.store.create(Risk(**risk()))
        events=[Event(**event("risco","DEMO-R1","iniciar","identificado")) for _ in range(2)]
        def call(e):
            try:
                return self.store.event(e)
            except RiskConflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(call,events))
        self.assertEqual(sum(r is not None for r in results),1)
        accepted=events[next(i for i,r in enumerate(results) if r is not None)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=list(pool.map(call,[accepted,accepted]))
        self.assertEqual(a,b)
        self.assertEqual(len(self.store.detail("risco","DEMO-R1")["eventos"]),1)

    def test_context_read_only_and_foreign_database(self):
        pcp_path=self.folder/"pcp.sqlite"
        pcp=ProductionStore(pcp_path)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        other=self.folder/"stock.sqlite"
        InventoryStore(other)
        before={p:p.read_bytes() for p in (pcp_path,other)}
        with self.assertRaises(sqlite3.DatabaseError):
            RiskStore(other)
        env={"QUALITYRPA_PRODUCTION_PLAN_PATH":str(pcp_path),"QUALITYRPA_RISK_PATH":str(self.path)}
        r=context("producao","DEMO-OP1",env)
        self.assertEqual(r["referencia"]["dados"]["demanda"],100)
        self.assertFalse(r["risco_calculado_automaticamente"])
        self.assertEqual(context("manutencao","DEMO-OS",env)["referencia"]["status"],"nao_configurada")
        env["QUALITYRPA_RISK_PATH"]=str(pcp_path)
        self.assertEqual(context("producao","DEMO-OP1",env)["referencia"]["status"],"colisao_de_caminho")
        self.assertEqual(before,{p:p.read_bytes() for p in before})
