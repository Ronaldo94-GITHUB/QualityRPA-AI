import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.process_engineering import Design,Decision,EngineeringStore,ProcessConflict,ProcessMissing,analyze


def step(code="DEMO-CORTE",cycle=150,wait=240,parallel=1,va=True):
    return {"codigo":code,"responsavel_demo":"DEMO-OPERADOR","ciclo_seg":cycle,"espera_seg":wait,
            "postos_paralelos":parallel,"agrega_valor":va}


def design(**kw):
    return {"codigo":"DEMO-MAPA","revisao":1,"setor":"DEMO-PROD","responsavel_demo":"DEMO-GESTOR",
            "sipoc":{"fornecedores":["DEMO-FORN"],"entradas":["DEMO-MAT"],"saidas":["DEMO-PRODUTO"],"clientes":["DEMO-CLIENTE"]},
            "tempo_liquido_turno_seg":28800,"demanda_turno":240,
            "as_is":[step(),step("DEMO-MONTAGEM",100,60,1,False)],
            "to_be":[step(cycle=110,wait=60),step("DEMO-MONTAGEM",90,30,1,False)],
            "confirma_simulacao":True,**kw}


def event(action="enviar_revisao",state="rascunho",actor="DEMO-GESTOR",**kw):
    return {"operacao_id":uuid4().hex,"codigo":"DEMO-MAPA","revisao":1,"estado_esperado":state,
            "acao":action,"ator_demo":actor,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class ProcessEngineeringTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"engineering.sqlite"
        self.store=EngineeringStore(self.path)

    def create(self,**kw):
        return self.store.create(Design(**design(**kw)))

    def decision(self,*args,**kw):
        return self.store.decision(Decision(**event(*args,**kw)))

    def test_formula_and_direction(self):
        a=analyze(Design(**design()))
        self.assertEqual(a["as_is"]["lead_time_seg"],550)
        self.assertEqual(a["to_be"]["lead_time_seg"],290)
        self.assertEqual(a["reducao_lead_time_seg"],260)
        self.assertEqual(a["as_is"]["valor_agregado_seg"],150)
        self.assertAlmostEqual(a["as_is"]["eficiencia_fluxo_pct"],27.2727,places=4)
        self.assertEqual(a["as_is"]["takt_seg"],120)
        self.assertEqual(a["as_is"]["capacidade_teorica_turno_un"],192)
        self.assertEqual(a["to_be"]["capacidade_teorica_turno_un"],261)
        self.assertFalse(a["as_is"]["demanda_atendida"])
        self.assertTrue(a["to_be"]["demanda_atendida"])
        self.assertEqual(a["as_is"]["restricoes"],["DEMO-CORTE"])
        self.assertEqual(a["variacao_capacidade_turno_un"],69)
        self.assertFalse(a["medicao_verificada"])
        self.assertFalse(a["ganho_financeiro_real"])
        worse=analyze(Design(**design(to_be=[step(cycle=800)])))
        self.assertLess(worse["reducao_lead_time_pct"],0)

    def test_parallel_stations_and_ties(self):
        a=analyze(Design(**design(tempo_liquido_turno_seg=100,demanda_turno=3,
            as_is=[step(cycle=100,wait=0,parallel=3),step("DEMO-B",100,0,3)])))
        self.assertEqual(a["as_is"]["lead_time_seg"],200)
        self.assertEqual(a["as_is"]["capacidade_teorica_turno_un"],3)
        self.assertTrue(a["as_is"]["demanda_atendida"])
        self.assertEqual(a["as_is"]["restricoes"],["DEMO-CORTE","DEMO-B"])
        self.assertTrue(all(not s["acima_takt"] for s in a["as_is"]["etapas"]))
        a=analyze(Design(**design(tempo_liquido_turno_seg=99,demanda_turno=3,as_is=[step(cycle=100,parallel=3)])))
        self.assertEqual(a["as_is"]["capacidade_teorica_turno_un"],2)
        self.assertFalse(a["as_is"]["demanda_atendida"])

    def test_validation(self):
        invalid=[{"demanda_turno":0},{"tempo_liquido_turno_seg":86401},{"as_is":[]},
                 {"as_is":[step(),step()]},{"as_is":[step(parallel=0)]},{"as_is":[step(cycle=0)]},
                 {"as_is":[step(wait=-1)]},{"as_is":[step(va="true")]},{"confirma_simulacao":False},
                 {"codigo":"REAL-MAP"},{"revisao":11},{"revisao":True},{"secret":"not allowed"},
                 {"sipoc":{"fornecedores":["DEMO-F","DEMO-F"],"entradas":["DEMO-I"],"saidas":["DEMO-O"],"clientes":["DEMO-C"]}}]
        for payload in invalid:
            with self.subTest(payload=payload),self.assertRaises(ValidationError):
                Design(**design(**payload))

    def test_lifecycle_and_immutable_revision(self):
        first=self.create()
        self.assertEqual(first,self.create())
        with self.assertRaises(ProcessConflict): self.create(demanda_turno=300)
        with self.assertRaises(ProcessConflict): self.create(revisao=2)
        with self.assertRaises(ProcessConflict): self.decision("aprovar","rascunho","DEMO-REVISOR")
        with self.assertRaises(ProcessConflict): self.decision(actor="DEMO-OUTRO")
        submitted=Decision(**event())
        result=self.store.decision(submitted)
        self.assertEqual(result,self.store.decision(submitted))
        with self.assertRaises(ProcessConflict):
            self.store.decision(Decision(**{**submitted.model_dump(),"evidencia_demo":"DEMO-OTHER"}))
        for actor in ("DEMO-GESTOR","DEMO-OPERADOR"):
            with self.assertRaises(ProcessConflict): self.decision("aprovar","em_revisao",actor)
        self.decision("aprovar","em_revisao","DEMO-REVISOR")
        self.assertEqual(self.store.detail("DEMO-MAPA",1)["status"],"aprovado")
        self.assertEqual(self.store.indicators()["mapas_aprovados"],1)
        with self.assertRaises(ProcessConflict): self.create(revisao=3)
        with self.assertRaises(ProcessConflict): self.create(revisao=2,responsavel_demo="DEMO-NOVO")
        self.create(revisao=2,demanda_turno=400)
        self.decision(revisao=2)
        # Rejection leaves the previous published design intact.
        self.decision("rejeitar","em_revisao","DEMO-REVISOR",revisao=2)
        self.assertEqual(self.store.detail("DEMO-MAPA",1)["status"],"aprovado")
        self.create(revisao=3,demanda_turno=400)
        self.decision(revisao=3)
        approved=self.decision("aprovar","em_revisao","DEMO-REVISOR",revisao=3)
        self.assertEqual(approved["revisao_substituida"],1)
        self.assertEqual(self.store.detail("DEMO-MAPA",1)["status"],"substituido")
        self.assertEqual(self.store.detail("DEMO-MAPA",2)["status"],"rejeitado")
        self.assertEqual(self.store.indicators(),{"mapas_processos":1,"revisoes":3,"mapas_rascunho":0,
            "mapas_em_revisao":0,"mapas_aprovados":1,"mapas_rejeitados":1,"mapas_substituidos":1,
            "mapas_com_deficit_capacidade":1})
        page=self.store.history("DEMO-MAPA",limit=2)
        older=self.store.history("DEMO-MAPA",page["proximo_cursor"])
        self.assertEqual(len(page["eventos"])+len(older["eventos"]),6)
        self.assertIsNone(older["proximo_cursor"])
        self.assertEqual(len(self.store.list()),3)

    def test_concurrent_decision_and_replay_after_reopen(self):
        self.create()
        self.decision()
        a=Decision(**event("aprovar","em_revisao","DEMO-REV-A"))
        b=Decision(**event("rejeitar","em_revisao","DEMO-REV-B"))
        def run(d):
            try: return EngineeringStore(self.path).decision(d)
            except ProcessConflict: return None
        with ThreadPoolExecutor(max_workers=2) as ex:
            results=list(ex.map(run,(a,b)))
        self.assertEqual(sum(r is not None for r in results),1)
        i=0 if results[0] is not None else 1
        self.assertEqual(EngineeringStore(self.path).decision((a,b)[i]),results[i])

    def test_foreign_db_untouched_and_missing(self):
        with self.assertRaises(ProcessMissing): self.store.detail("DEMO-MISSING",1)
        with self.assertRaises(ProcessMissing): self.store.history("DEMO-MISSING")
        with self.assertRaises(ProcessMissing): self.decision()
        foreign=self.path.with_name("foreign.sqlite")
        with closing(sqlite3.connect(foreign)) as db,db:
            db.execute("CREATE TABLE private(value TEXT)")
            db.execute("INSERT INTO private VALUES ('keep')")
        before=foreign.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError): EngineeringStore(foreign)
        self.assertEqual(before,foreign.read_bytes())
