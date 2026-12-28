import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.competencies import Role, Assessment, Plan, Event, SkillStore, SkillConflict, SkillMissing, context
from app.inventory import InventoryStore
from app.production_planning import ProductionStore, Shift, Order
from test_production_planning import shift, order


def role(**kw):
    return {**dict(codigo="DEMO-F1",area="producao",requisitos=[
        dict(competencia="DEMO-H1",nivel_requerido=3,exige_validade=False),
        dict(competencia="DEMO-H2",nivel_requerido=3,exige_validade=True),
        dict(competencia="DEMO-H3",nivel_requerido=2,exige_validade=True),
        dict(competencia="DEMO-H4",nivel_requerido=2,exige_validade=True)],confirma_simulacao=True),**kw}


def assessment(**kw):
    return {**dict(codigo="DEMO-AV1",funcao="DEMO-F1",perfil_demo="DEMO-PERFIL1",responsavel_demo="DEMO-RESP",
        data_referencia="2026-12-20",prazo="2026-12-25",confirma_simulacao=True,observacoes=[
        dict(competencia="DEMO-H1",nivel_declarado=3,evidencia_demo="DEMO-E1"),
        dict(competencia="DEMO-H2",nivel_declarado=1,evidencia_demo="DEMO-E2",validade_ate="2026-12-24"),
        dict(competencia="DEMO-H3",nivel_declarado=None),
        dict(competencia="DEMO-H4",nivel_declarado=2,evidencia_demo="DEMO-E4",validade_ate="2027-01-26")]),**kw}


def plan(**kw):
    return {**dict(codigo="DEMO-PL1",avaliacao="DEMO-AV1",competencia="DEMO-H2",treinamento_demo="DEMO-CURSO",
        modalidade="curso",minutos_planejados=120,responsavel_demo="DEMO-RESP",data_referencia="2026-12-26",
        prazo="2026-12-30",confirma_simulacao=True),**kw}


def event(kind,code,action,state,actor="DEMO-RESP",**kw):
    return {**dict(tipo=kind,codigo=code,acao=action,estado_esperado=state,ator_demo=actor,
        evidencia_demo="DEMO-EVID",data_evento="2026-12-22",operacao_id=uuid4().hex,confirma_simulacao=True),**kw}


class SkillTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.folder=Path(t.name)
        self.path=self.folder/"skills.sqlite"
        self.store=SkillStore(self.path)

    def review(self, code="DEMO-AV1", when="2026-12-22"):
        self.store.event(Event(**event("avaliacao",code,"submeter","rascunho",data_evento=when)))
        return self.store.event(Event(**event("avaliacao",code,"aprovar","em_revisao","DEMO-REV",data_evento=when)))

    def opening(self):
        self.store.create(Role(**role()))
        self.store.create(Assessment(**assessment()))

    def test_matrix_and_dates(self):
        self.opening()
        rows=self.store.matrix("DEMO-AV1","2026-12-24")["matriz"]
        self.assertEqual([x["situacao"] for x in rows],["atende_declarado","lacuna","sem_avaliacao","atende_declarado"])
        self.assertEqual(rows[1]["dias_ate_validade"],0)
        self.assertTrue(rows[1]["vence_em_30_dias"])
        self.assertIsNone(rows[2]["lacuna_niveis"])
        r=self.store.matrix("DEMO-AV1","2026-12-27")
        self.assertFalse(r["revisado_na_referencia"])
        self.assertEqual(r["matriz"][1]["situacao"],"vencida")
        self.assertEqual(r["matriz"][1]["lacuna_niveis"],2)
        self.assertTrue(r["matriz"][3]["vence_em_30_dias"])
        with self.assertRaises(SkillConflict):
            self.store.matrix("DEMO-AV1","2026-12-19")
        self.review()
        self.assertTrue(self.store.matrix("DEMO-AV1","2026-12-22")["revisado_na_referencia"])
        self.assertFalse(self.store.matrix("DEMO-AV1","2026-12-21")["revisado_na_referencia"])

    def test_strict_validation(self):
        r=role()
        a=assessment()
        invalid=[
            (Role,role(requisitos=[])),(Role,role(requisitos=[r["requisitos"][0]]*2)),
            (Role,role(requisitos=[{**r["requisitos"][0],"nivel_requerido":0}])),
            (Role,role(codigo="REAL")),(Role,role(confirma_simulacao=False)),
            (Assessment,assessment(observacoes=[a["observacoes"][0]]*2)),
            (Assessment,assessment(observacoes=[{**a["observacoes"][0],"nivel_declarado":True}])),
            (Assessment,assessment(observacoes=[{**a["observacoes"][0],"nivel_declarado":5}])),
            (Assessment,assessment(observacoes=[{**a["observacoes"][0],"evidencia_demo":None}])),
            (Assessment,assessment(observacoes=[{**a["observacoes"][2],"evidencia_demo":"DEMO-E1"}])),
            (Assessment,assessment(observacoes=[{**a["observacoes"][2],"validade_ate":"2027-01-01"}])),
            (Assessment,assessment(data_referencia="2026-02-30")),(Assessment,assessment(prazo="2026-12-19")),
            (Assessment,assessment(nome="private")),(Plan,plan(minutos_planejados=0)),
            (Event,event("plano","DEMO-PL1","submeter","planejado")),
            (Event,event("avaliacao","DEMO-AV1","submeter","rascunho",minutos_declarados=60)),
            (Event,event("plano","DEMO-PL1","aprovar","em_revisao","DEMO-REV",minutos_declarados=60))]
        for i,(model,data) in enumerate(invalid):
            with self.subTest(case=i),self.assertRaises(ValidationError):
                model(**data)

    def test_role_snapshot_and_cross_record_validation(self):
        with self.assertRaises(SkillMissing):
            self.store.create(Assessment(**assessment()))
        first=self.store.create(Role(**role()))
        self.assertEqual(first,self.store.create(Role(**role(requisitos=list(reversed(role()["requisitos"]))))))
        with self.assertRaises(SkillConflict):
            self.store.create(Role(**role(area="qualidade")))
        a=assessment()
        for obs in (a["observacoes"][:-1],
                    [{**x,"validade_ate":None} if x["competencia"]=="DEMO-H2" else x for x in a["observacoes"]],
                    [{**x,"validade_ate":"2027-01-01"} if x["competencia"]=="DEMO-H1" else x for x in a["observacoes"]]):
            with self.subTest(obs=obs),self.assertRaises(SkillConflict):
                self.store.create(Assessment(**assessment(observacoes=obs)))
        r=self.store.create(Assessment(**a))
        self.assertEqual(r,self.store.create(Assessment(**a)))
        with self.assertRaises(SkillConflict):
            self.store.create(Assessment(**assessment(codigo="DEMO-AV2")))
        with self.assertRaises(SkillConflict):
            self.store.create(Plan(**plan()))

    def test_review_idempotency_and_immutable_training(self):
        self.opening()
        bad=event("avaliacao","DEMO-AV1","submeter","rascunho",data_evento="2026-12-19")
        with self.assertRaises(SkillConflict):
            self.store.event(Event(**bad))
        d=Event(**event("avaliacao","DEMO-AV1","submeter","rascunho"))
        first=self.store.event(d)
        self.assertEqual(first,self.store.event(d))
        with self.assertRaises(SkillConflict):
            self.store.event(Event(**event("avaliacao","DEMO-AV1","aprovar","em_revisao")))
        decision=Event(**event("avaliacao","DEMO-AV1","aprovar","em_revisao","DEMO-REV"))
        approved=self.store.event(decision)
        self.assertEqual(approved,SkillStore(self.path).event(decision))
        with self.assertRaises(SkillConflict):
            self.store.event(Event(**{**decision.model_dump(),"evidencia_demo":"DEMO-DIFF"}))
        assessment_before=self.store.detail("avaliacao","DEMO-AV1")
        with self.assertRaises(SkillConflict):
            self.store.create(Plan(**plan(competencia="DEMO-NONE")))
        with self.assertRaises(SkillConflict):
            self.store.create(Plan(**plan(data_referencia="2026-12-21")))
        result=self.store.create(Plan(**plan()))
        self.assertEqual(result["situacao_origem"],"vencida")
        with self.assertRaises(SkillConflict):
            self.store.create(Plan(**plan(codigo="DEMO-PL2")))
        d=Event(**event("plano","DEMO-PL1","submeter","planejado",data_evento="2026-12-27",minutos_declarados=90))
        self.store.event(d)
        self.store.event(Event(**event("plano","DEMO-PL1","aprovar","em_revisao","DEMO-REV",data_evento="2026-12-27")))
        self.assertEqual(self.store.detail("plano","DEMO-PL1")["registro"]["minutos_declarados"],90)
        self.assertEqual(self.store.detail("avaliacao","DEMO-AV1"),assessment_before)
        m=self.store.indicators("2026-12-27")
        self.assertEqual((m["competencias_requisitos"],m["competencias_atendem_declarado"],m["competencias_lacunas"],
                          m["competencias_sem_avaliacao"],m["competencias_validade_vencida"],m["competencias_vencem_30_dias"],
                          m["competencias_cobertura_pct"],m["competencias_planos_revisados"],m["competencias_minutos_treinamento_revisados"]),
                         (4,2,1,1,1,1,50,1,90))

    def test_latest_reviewed_snapshot_and_missing_coverage(self):
        self.opening()
        self.assertIsNone(self.store.indicators("2026-12-26")["competencias_cobertura_pct"])
        self.assertEqual(self.store.indicators("2026-12-26")["competencias_revisoes_atrasadas"],1)
        self.review()
        obs=[{**x,"nivel_declarado":4,"validade_ate":"2027-12-31","evidencia_demo":"DEMO-NEW"}
             if x["competencia"]=="DEMO-H2" else x for x in assessment()["observacoes"]]
        second=assessment(codigo="DEMO-AV2",data_referencia="2026-12-28",prazo="2027-01-01",observacoes=obs)
        self.store.create(Assessment(**second))
        self.assertEqual(self.store.indicators("2026-12-29")["competencias_cobertura_pct"],50)
        self.review("DEMO-AV2","2026-12-30")
        self.assertEqual(self.store.indicators("2026-12-29")["competencias_cobertura_pct"],50)
        self.assertEqual(self.store.indicators("2026-12-30")["competencias_cobertura_pct"],75)
        self.assertEqual(self.store.indicators("2026-12-30")["competencias_requisitos"],4)

    def test_concurrency(self):
        self.opening()
        submit=Event(**event("avaliacao","DEMO-AV1","submeter","rascunho"))
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _:SkillStore(self.path).event(submit),range(4)))
        self.assertTrue(all(x==results[0] for x in results))
        def decide(action):
            try:
                return SkillStore(self.path).event(Event(**event("avaliacao","DEMO-AV1",action,"em_revisao","DEMO-REV")))["estado_novo"]
            except SkillConflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(decide,("aprovar","rejeitar")))
        self.assertIn("conflict",results)
        self.assertEqual(len(self.store.detail("avaliacao","DEMO-AV1")["eventos"]),2)

    def test_foreign_db_and_context_preservation(self):
        path=self.folder/"stock.sqlite"
        InventoryStore(path)
        before=path.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            SkillStore(path)
        self.assertEqual(path.read_bytes(),before)
        pcp=self.folder/"pcp.sqlite"
        s=ProductionStore(pcp)
        s.create_shift(Shift(**shift()))
        s.create_order(Order(**order()))
        prior=pcp.read_bytes()
        result=context("producao","DEMO-OP1",{"QUALITYRPA_PRODUCTION_PLAN_PATH":str(pcp)})
        self.assertEqual(result["referencia"]["dados"]["demanda"],100)
        self.assertFalse(result["competencias_inferidas"])
        self.assertEqual(pcp.read_bytes(),prior)
