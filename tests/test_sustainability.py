import os
import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.sustainability import Study, Event, ResourceStore, ResourceConflict, ResourceMissing, analyze, context
from app.inventory import InventoryStore
from app.production_planning import ProductionStore, Shift, Order
from test_production_planning import shift, order
from app.industrial_costs import CostStore


def study(**kw):
    return {**dict(codigo="DEMO-REC1", setor_demo="DEMO-PROD", equipamento_demo="DEMO-M1",
                   produto_demo="DEMO-P1", responsavel_demo="DEMO-RESP", inicio="2026-12-20", fim="2026-12-22",
                   prazo_revisao="2026-12-26", energia_wh=800000, agua_l=8000, residuos_g=50000,
                   residuos_valorizados_g=30000, unidades=100, inicio_base="2026-12-10", fim_base="2026-12-12",
                   energia_base_wh=1000000, agua_base_l=10000, residuos_base_g=60000, unidades_base=100,
                   meta_energia_pct=15, meta_agua_pct=20, meta_residuos_pct=20,
                   fator_energia_gco2e_kwh=100, fonte_fator_demo="DEMO-FATOR", tarifa_energia_centavos_kwh=80,
                   tarifa_agua_centavos_m3=300, confirma_simulacao=True), **kw}


def event(action, state, actor="DEMO-RESP", **kw):
    return {**dict(codigo="DEMO-REC1", operacao_id=uuid4().hex, acao=action, estado_esperado=state,
                   ator_demo=actor, evidencia_demo="DEMO-EVID", data_evento="2026-12-23", confirma_simulacao=True), **kw}


def no_base(**kw):
    return study(inicio_base=None, fim_base=None, energia_base_wh=None, agua_base_l=None, residuos_base_g=None,
                 unidades_base=None, meta_energia_pct=None, meta_agua_pct=None, meta_residuos_pct=None, **kw)


class ResourceTests(unittest.TestCase):
    def setUp(self):
        t=TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.folder=Path(t.name)
        self.path=self.folder/"resource.sqlite"
        self.store=ResourceStore(self.path)

    def test_units_targets_and_estimates(self):
        a=analyze(Study(**study()))
        expected={"energia_kwh":800,"agua_m3":8,"residuos_kg":50,"residuos_valorizados_kg":30,
                  "residuos_nao_valorizados_kg":20,"valorizacao_pct":60,"emissoes_energia_estimadas_kgco2e":80,
                  "custo_energia_estimado_centavos":64000,"custo_agua_estimado_centavos":2400,
                  "energia_intensidade":8,"agua_intensidade":80,"residuos_intensidade":0.5,
                  "energia_intensidade_base":10,"agua_intensidade_base":100,"residuos_intensidade_base":0.6,
                  "energia_reducao_intensidade_pct":20,"agua_reducao_intensidade_pct":20,
                  "residuos_reducao_intensidade_pct":16.667,"energia_meta_atingida":True,
                  "agua_meta_atingida":True,"residuos_meta_atingida":False}
        self.assertEqual(a,expected)

    def test_normalization_and_rounding(self):
        a=analyze(Study(**study(unidades=50)))
        self.assertEqual(a["energia_reducao_intensidade_pct"],-60)
        self.assertFalse(a["energia_meta_atingida"])
        a=analyze(Study(**study(energia_wh=800001,meta_energia_pct=20)))
        self.assertEqual(a["energia_reducao_intensidade_pct"],20)
        self.assertFalse(a["energia_meta_atingida"])  # rounded display must not pass
        a=analyze(Study(**study(energia_wh=0,meta_energia_pct=100)))
        self.assertTrue(a["energia_meta_atingida"])

    def test_missing_zero_and_explicit_factor(self):
        a=analyze(Study(**no_base(unidades=0,residuos_g=0,residuos_valorizados_g=0,
                                  fator_energia_gco2e_kwh=None,fonte_fator_demo=None,
                                  tarifa_energia_centavos_kwh=None,tarifa_agua_centavos_m3=None)))
        for k in ("energia_intensidade","agua_intensidade","residuos_intensidade","valorizacao_pct",
                  "emissoes_energia_estimadas_kgco2e","custo_energia_estimado_centavos","custo_agua_estimado_centavos",
                  "energia_reducao_intensidade_pct","energia_meta_atingida"):
            with self.subTest(k=k):
                self.assertIsNone(a[k])
        self.assertEqual(analyze(Study(**no_base(fator_energia_gco2e_kwh=0)))["emissoes_energia_estimadas_kgco2e"],0)
        a=analyze(Study(**study(energia_base_wh=0,meta_energia_pct=None)))
        self.assertEqual(a["energia_intensidade_base"],0)
        self.assertIsNone(a["energia_reducao_intensidade_pct"])

    def test_validation(self):
        invalid=[{"energia_wh":-1},{"agua_l":True},{"residuos_g":0},{"unidades":"100"},
                 {"unidades":0},{"inicio":"2026-02-30"},{"fim":"2026-12-19"},{"prazo_revisao":"2026-12-21"},
                 {"fim_base":None},{"fim_base":"2026-12-21"},{"fim_base":"2026-12-11"},{"energia_base_wh":0},
                 {"meta_energia_pct":101},{"fator_energia_gco2e_kwh":None},{"fonte_fator_demo":None},
                 {"codigo":"REAL"},{"confirma_simulacao":False},{"descricao":"private"},{"tarifa_agua_centavos_m3":1.1},
                 {"energia_wh":1000000001},{"unidades_base":0}]
        for change in invalid:
            with self.subTest(change=change), self.assertRaises(ValidationError):
                Study(**study(**change))
        with self.assertRaises(ValidationError):
            Event(**event("submeter","rascunho",data_evento="2026-13-01"))

    def test_lifecycle_idempotency_and_review_aggregate(self):
        d=Study(**study())
        a=self.store.create(d)
        self.assertEqual(a,self.store.create(d))
        with self.assertRaises(ResourceConflict):
            self.store.create(Study(**study(energia_wh=1)))
        self.assertEqual(self.store.indicators("2026-12-27")["recursos_atrasados"],1)
        self.assertIsNone(self.store.indicators("2026-12-27")["recursos_metas_atingidas_pct"])
        with self.assertRaises(ResourceConflict):
            self.store.event(Event(**event("submeter","rascunho",data_evento="2026-12-21")))
        submit=Event(**event("submeter","rascunho"))
        first=self.store.event(submit)
        self.assertEqual(first,self.store.event(submit))
        with self.assertRaises(ResourceConflict):
            self.store.event(Event(**event("aprovar","em_revisao")))
        with self.assertRaises(ResourceConflict):
            self.store.event(Event(**event("aprovar","em_revisao","DEMO-REV",data_evento="2026-12-22")))
        approval=Event(**event("aprovar","em_revisao","DEMO-REV"))
        result=self.store.event(approval)
        restored=ResourceStore(self.path)
        self.assertEqual(result,restored.event(approval))
        with self.assertRaises(ResourceConflict):
            restored.event(Event(**{**approval.model_dump(),"evidencia_demo":"DEMO-NEW"}))
        self.assertEqual(restored.create(d)["status"],"revisado")
        self.assertEqual(len(restored.detail(d.codigo)["eventos"]),2)
        m=restored.indicators("2026-12-27")
        self.assertEqual((m["recursos_revisados"],m["recursos_metas_revisadas"],m["recursos_metas_atingidas"],
                          m["recursos_metas_atingidas_pct"],m["recursos_atrasados"],m["recursos_estimativas_emissoes_revisadas"]),
                         (1,3,2,66.667,0,1))
        self.assertFalse(any(k.endswith("_kwh") or k.endswith("_centavos") for k in m))

    def test_rejection_cancellation_and_missing(self):
        for code,action in (("DEMO-REC1","cancelar"),("DEMO-REC2","rejeitar")):
            self.store.create(Study(**study(codigo=code)))
            if action=="rejeitar":
                self.store.event(Event(**event("submeter","rascunho",codigo=code)))
                state,actor="em_revisao","DEMO-REV"
            else:
                state,actor="rascunho","DEMO-RESP"
            self.store.event(Event(**event(action,state,actor,codigo=code)))
        m=self.store.indicators("2027-01-01")
        self.assertEqual((m["recursos_rejeitados"],m["recursos_cancelados"],m["recursos_metas_revisadas"]),(1,1,0))
        with self.assertRaises(ResourceMissing):
            self.store.detail("DEMO-NONE")

    def test_concurrent_replay_and_competing_decision(self):
        self.store.create(Study(**study()))
        submit=Event(**event("submeter","rascunho"))
        with ThreadPoolExecutor(max_workers=4) as pool:
            results=list(pool.map(lambda _: ResourceStore(self.path).event(submit),range(4)))
        self.assertTrue(all(r==results[0] for r in results))
        def decide(action):
            try:
                return ResourceStore(self.path).event(Event(**event(action,"em_revisao","DEMO-REV")))["estado_novo"]
            except ResourceConflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            outcomes=list(pool.map(decide,("aprovar","rejeitar")))
        self.assertIn("conflict",outcomes)
        self.assertEqual(len(self.store.detail("DEMO-REC1")["eventos"]),2)

    def test_foreign_database_preserved_and_context(self):
        other=self.folder/"stock.sqlite"
        InventoryStore(other)
        before=other.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            ResourceStore(other)
        self.assertEqual(other.read_bytes(),before)
        pcp=self.folder/"pcp.sqlite"
        s=ProductionStore(pcp)
        s.create_shift(Shift(**shift()))
        s.create_order(Order(**order()))
        prior=pcp.read_bytes()
        env={"QUALITYRPA_PRODUCTION_PLAN_PATH":str(pcp)}
        data=context("producao","DEMO-OP1",env)
        self.assertEqual(data["referencia"]["dados"]["demanda"],100)
        self.assertFalse(data["dados_importados"])
        self.assertEqual(pcp.read_bytes(),prior)
        self.assertEqual(context("custos","DEMO-C1",{})["referencia"]["status"],"nao_configurada")
        cost=self.folder/"cost.sqlite"
        CostStore(cost)
        self.assertFalse(context("custos","DEMO-C1",{"QUALITYRPA_COSTS_PATH":str(cost)})["referencia"]["dados"]["encontrado"])
