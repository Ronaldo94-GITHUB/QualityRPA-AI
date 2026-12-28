import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import TypeAdapter, ValidationError
from app.industrial_costs import (CostStore,CostConflict,CostMissing,Center,Study,Event,analyze,rounded_ratio,context)
from app.inventory import InventoryStore
from app.production_planning import ProductionStore,Shift,Order
from app.lean import LeanStore,Kaizen
from test_production_planning import shift,order
from test_lean import study as lean_study

adapter=TypeAdapter(Study)


def center(**kw):
    return {"codigo":"DEMO-CC1","categoria":"geral","confirma_simulacao":True,**kw}


def study(tipo="producao",**kw):
    specific={
        "producao":{"unidades_totais":100,"unidades_conformes":95,"maquina_min":120,
                    "taxa_maquina_centavos_h":10000,"materiais_centavos":50000,"mao_obra_centavos":20000,"indiretos_centavos":10000},
        "manutencao":{"mao_obra_min":90,"taxa_mao_obra_centavos_h":8000,"pecas_centavos":15000,
                      "servicos_centavos":10000,"outros_centavos":0,"parada_min":60,"taxa_oportunidade_centavos_h":25000},
        "copq":{"refugo_un":5,"custo_refugo_un_centavos":1000,"retrabalho_min":30,"taxa_retrabalho_centavos_h":6000,
                "materiais_retrabalho_centavos":2000,"falhas_externas_centavos":0,"outros_centavos":0},
        "desperdicio":{"desperdicio":"espera","unidade":"minutos","quantidade":30,"custo_unitario_centavos":200},
        "custo_hora":{"fixos_anuais_centavos":10_000_000,"horas_produtivas_ano":2000,"variaveis_centavos_h":2500},
        "roi":{"investimento_centavos":1_000_000,"custo_mensal_atual_centavos":400000,
               "custo_mensal_proposto_centavos":250000,"horizonte_meses":12}
    }
    return {"tipo":tipo,"codigo":"DEMO-CUSTO1","centro":"DEMO-CC1","responsavel_demo":"DEMO-RESP",
            "data_referencia":"2026-12-28","prazo_revisao":"2026-12-29","confirma_simulacao":True,
            **specific[tipo],**kw}


def event(acao="submeter",estado="rascunho",ator="DEMO-RESP",**kw):
    return {"codigo":"DEMO-CUSTO1","operacao_id":uuid4().hex,"acao":acao,"estado_esperado":estado,
            "ator_demo":ator,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class CostTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.path=self.folder/"cost.sqlite"
        self.store=CostStore(self.path)

    def create(self,tipo="producao",**kw):
        return self.store.create(adapter.validate_python(study(tipo,**kw)))

    def transition(self,*args,**kw):
        return self.store.event(Event(**event(*args,**kw)))

    def calc(self,tipo,**kw):
        return analyze(adapter.validate_python(study(tipo,**kw)))

    def test_formulas(self):
        expectations=(
            ("producao","maquina_centavos",20000),("producao","custo_total_estimado_centavos",100000),
            ("producao","custo_por_unidade_total_centavos",1000),("producao","custo_por_unidade_conforme_centavos",1053),
            ("producao","unidades_conformes_h",47.5),("producao","qualidade_pct",95),
            ("manutencao","custo_direto_estimado_centavos",37000),("manutencao","oportunidade_parada_estimativa_centavos",25000),
            ("copq","copq_estimado_centavos",10000),("desperdicio","custo_desperdicio_estimado_centavos",6000),
            ("custo_hora","custo_hora_estimado_centavos",7500),("roi","roi_simples_pct",80),
            ("roi","beneficio_liquido_estimado_centavos",800000),("roi","payback_simples_meses",6.67))
        for kind,k,expected in expectations:
            with self.subTest(kind=kind,metric=k):
                self.assertEqual(self.calc(kind)[k],expected)
        self.assertNotIn("custo_total_estimado_centavos",self.calc("manutencao"))
        self.assertEqual(self.calc("desperdicio",quantidade=1_000_000,custo_unitario_centavos=1_000_000_000)["custo_desperdicio_estimado_centavos"],10**15)

    def test_rounding_and_empty_denominator(self):
        for n,d,result in ((1,2,1),(-1,2,-1),(1,3,0),(-2,3,-1),(5,2,3),(10,4,3)):
            with self.subTest(n=n,d=d):
                self.assertEqual(rounded_ratio(n,d),result)
        p=self.calc("producao",unidades_conformes=0,maquina_min=1,taxa_maquina_centavos_h=30)
        self.assertIsNone(p["custo_por_unidade_conforme_centavos"])
        self.assertEqual((p["maquina_centavos"],p["unidades_conformes_h"]),(1,0))
        for cost in (400000,500000):
            r=self.calc("roi",custo_mensal_proposto_centavos=cost)
            self.assertIsNone(r["payback_simples_meses"])
            self.assertLessEqual(r["roi_simples_pct"],-100)
            self.assertFalse(r["retorno_no_horizonte"])
        r=self.calc("roi",investimento_centavos=150000,horizonte_meses=1)
        self.assertEqual(r["roi_simples_pct"],0)
        self.assertTrue(r["retorno_no_horizonte"])

    def test_invalid_payloads(self):
        for d in (study(codigo="REAL"),study(confirma_simulacao=False),study(unidades_conformes=101),
                  study(unidades_totais=0),study(maquina_min=0),study(taxa_maquina_centavos_h=True),
                  study(materiais_centavos=1.5),study(mao_obra_centavos=-1),study(indiretos_centavos="100"),
                  study(prazo_revisao="2026-12-27"),study(data_referencia="2026-02-30"),study(extra="private"),
                  study("roi",investimento_centavos=0),study("roi",horizonte_meses=61),
                  study("custo_hora",horas_produtivas_ano=8761),study("desperdicio",desperdicio="invalid")):
            with self.subTest(tipo=d["tipo"]):
                with self.assertRaises(ValidationError):
                    adapter.validate_python(d)

    def test_centers_and_immutability(self):
        with self.assertRaises(CostMissing):
            self.create()
        c=Center(**center(categoria="producao"))
        self.assertEqual(self.store.center(c),self.store.center(c))
        with self.assertRaises(CostConflict):
            self.store.center(Center(**center(categoria="geral")))
        with self.assertRaises(CostConflict):
            self.create("roi")
        first=self.create()
        self.assertEqual(first,self.create())
        with self.assertRaises(CostConflict):
            self.create(materiais_centavos=1)
        self.assertEqual(first["moeda"],"BRL")
        self.assertEqual(first["status"],"rascunho")

    def test_review_lifecycle_and_exact_replay(self):
        self.store.center(Center(**center()))
        self.create("roi")
        with self.assertRaises(CostConflict):
            self.transition(ator="DEMO-OTHER")
        e=Event(**event())
        first=self.store.event(e)
        self.assertEqual(first["estado_novo"],"em_revisao")
        with self.assertRaises(CostConflict):
            self.transition("aprovar","em_revisao")
        done=self.transition("aprovar","em_revisao","DEMO-REV")
        self.assertEqual(done["estado_novo"],"revisado")
        self.assertEqual(CostStore(self.path).event(e),first)
        with self.assertRaises(CostConflict):
            self.store.event(e.model_copy(update={"evidencia_demo":"DEMO-DIFF"}))
        with self.assertRaises(CostConflict):
            self.transition("cancelar","revisado")
        self.assertEqual(len(self.store.detail("DEMO-CUSTO1")["eventos"]),2)
        self.assertEqual(self.store.indicators("2027-01-01")["roi_revisados_positivos_pct"],100)

    def test_aggregate_scope_negative_roi_cancel_reject(self):
        self.store.center(Center(**center()))
        self.create("roi",custo_mensal_proposto_centavos=500000)
        self.create("roi",codigo="DEMO-CUSTO2")
        self.create("copq",codigo="DEMO-CUSTO3")
        self.create("desperdicio",codigo="DEMO-CUSTO4")
        m=self.store.indicators("2027-01-01")
        self.assertEqual(m["custos_atrasados"],4)
        self.assertIsNone(m["roi_revisados_positivos_pct"])
        self.transition()
        self.transition("aprovar","em_revisao","DEMO-REV")
        self.transition(codigo="DEMO-CUSTO2")
        self.transition("rejeitar","em_revisao","DEMO-REV",codigo="DEMO-CUSTO2")
        self.transition("cancelar","rascunho",codigo="DEMO-CUSTO3")
        m=self.store.indicators("2027-01-01")
        self.assertEqual((m["custos_atrasados"],m["roi_revisados"],m["roi_revisados_positivos_pct"]),(1,1,0))
        self.assertFalse(any("centavos" in k for k in m))
        self.assertEqual(m["custos_rejeitados"],1)

    def test_concurrent_reviews(self):
        self.store.center(Center(**center()))
        self.create()
        self.transition()
        events=[Event(**event("aprovar","em_revisao",a)) for a in ("DEMO-R1","DEMO-R2")]
        def call(e):
            try:
                return self.store.event(e)
            except CostConflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(call,events))
        self.assertEqual(sum(x is not None for x in results),1)
        valid=events[next(i for i,r in enumerate(results) if r is not None)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            a,b=list(pool.map(call,[valid,valid]))
        self.assertEqual(a,b)
        self.assertEqual(len(self.store.detail("DEMO-CUSTO1")["eventos"]),2)

    def test_context_read_only_and_foreign_database(self):
        pcp_path=self.folder/"pcp.sqlite"
        pcp=ProductionStore(pcp_path)
        pcp.create_shift(Shift(**shift()))
        pcp.create_order(Order(**order()))
        lean_path=self.folder/"lean.sqlite"
        LeanStore(lean_path).create(Kaizen(**lean_study()))
        foreign=self.folder/"stock.sqlite"
        InventoryStore(foreign)
        before={p:p.read_bytes() for p in (pcp_path,lean_path,foreign)}
        with self.assertRaises(sqlite3.DatabaseError):
            CostStore(foreign)
        env={"QUALITYRPA_PRODUCTION_PLAN_PATH":str(pcp_path),"QUALITYRPA_LEAN_PATH":str(lean_path),
             "QUALITYRPA_COSTS_PATH":str(self.path)}
        data=context("producao","DEMO-OP1",env)
        self.assertEqual(data["referencia"]["dados"]["demanda"],100)
        self.assertIsNone(data["referencia"]["dados"]["total_declarado"])
        self.assertFalse(data["custos_importados"])
        self.assertEqual(context("roi","DEMO-L1",env)["referencia"]["dados"]["tipo"],"kaizen")
        self.assertEqual(context("manutencao","DEMO-OS",env)["referencia"]["status"],"nao_configurada")
        self.assertEqual(before,{p:p.read_bytes() for p in before})
        env["QUALITYRPA_COSTS_PATH"]=str(pcp_path)
        self.assertEqual(context("producao","DEMO-OP1",env)["referencia"]["status"],"colisao_de_caminho")
