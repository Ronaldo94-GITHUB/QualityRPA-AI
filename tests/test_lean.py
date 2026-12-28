import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import TypeAdapter, ValidationError
from app.lean import LeanStore, LeanConflict, LeanMissing, Event, Study, WASTES, analyze
from app.inventory import InventoryStore

adapter=TypeAdapter(Study)


def study(tipo="kaizen",**kw):
    specific={
        "kaizen":{"desperdicio":"espera","unidade":"segundos","linha_base":100,"meta":80,"direcao":"reduzir"},
        "spaghetti":{"atual":[{"x_cm":0,"y_cm":0},{"x_cm":0,"y_cm":300},{"x_cm":400,"y_cm":300}],
                     "proposta":[{"x_cm":0,"y_cm":0},{"x_cm":400,"y_cm":300}]},
        "smed":{"etapas":[{"codigo":"DEMO-S1","atual_seg":600,"proposta_seg":300,
                           "categoria_atual":"interno","categoria_proposta":"interno"},
                          {"codigo":"DEMO-S2","atual_seg":120,"proposta_seg":120,
                           "categoria_atual":"externo","categoria_proposta":"externo"}]},
        "kanban":{"demanda_un_h":60,"reposicao_min":30,"seguranca_pct":20,"capacidade_contentor":10},
        "trabalho_padronizado":{"revisao":1,"takt_seg":120,
                                "etapas":[{"codigo":"DEMO-E1","duracao_seg":60,"controle_demo":"DEMO-C1"},
                                          {"codigo":"DEMO-E2","duracao_seg":75,"controle_demo":"DEMO-C2"}]},
    }
    return {"tipo":tipo,"codigo":"DEMO-L1","processo":"DEMO-P1","responsavel_demo":"DEMO-RESP",
            "prazo":"2026-12-28","confirma_simulacao":True,**specific[tipo],**kw}


def event(acao="submeter",estado="rascunho",ator="DEMO-RESP",**kw):
    return {"codigo":"DEMO-L1","operacao_id":uuid4().hex,"acao":acao,"estado_esperado":estado,
            "ator_demo":ator,"evidencia_demo":"DEMO-EV","confirma_simulacao":True,**kw}


class LeanTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"lean.sqlite"
        self.store=LeanStore(self.path)

    def create(self,tipo="kaizen",**kw):
        return self.store.create(adapter.validate_python(study(tipo,**kw)))

    def transition(self,*args,**kw):
        return self.store.event(Event(**event(*args,**kw)))

    def test_calculations(self):
        for tipo,key,value in (
            ("kaizen","variacao_meta_pct",-20),
            ("spaghetti","reducao_distancia_pct",28.57),
            ("smed","reducao_interno_pct",50),
            ("smed","total_proposto_seg",420),
            ("kanban","cartoes_teoricos",4),
            ("trabalho_padronizado","saldo_seg",-15),
        ):
            with self.subTest(tipo=tipo,key=key):
                self.assertEqual(analyze(adapter.validate_python(study(tipo)))[key],value)
        self.assertEqual(analyze(adapter.validate_python(study("kanban",demanda_un_h=60,reposicao_min=10,seguranca_pct=0)))["cartoes_teoricos"],1)
        self.assertIsNone(analyze(adapter.validate_python(study("kaizen",linha_base=0,meta=5,direcao="aumentar")))["variacao_meta_pct"])
        external=[{"codigo":"DEMO-S1","atual_seg":2,"proposta_seg":2,"categoria_atual":"externo","categoria_proposta":"externo"}]
        self.assertIsNone(analyze(adapter.validate_python(study("smed",etapas=external)))["reducao_interno_pct"])

    def test_invalid_inputs(self):
        for d in (study(codigo="PRIVATE"),study(confirma_simulacao=False),study(meta=100),study(meta=101),
                  study(linha_base=True),study(meta="80"),study(prazo="2026-02-30"),study(extra="private"),
                  study("spaghetti",proposta=[{"x_cm":0,"y_cm":0},{"x_cm":1,"y_cm":1}]),
                  study("spaghetti",proposta=[{"x_cm":0,"y_cm":0},{"x_cm":0,"y_cm":0},{"x_cm":400,"y_cm":300}]),
                  study("kanban",capacidade_contentor=0),study("kanban",seguranca_pct=101),
                  study("smed",etapas=[]),study("trabalho_padronizado",revisao=0)):
            with self.subTest(tipo=d["tipo"]):
                with self.assertRaises(ValidationError):
                    adapter.validate_python(d)

    def test_kaizen_review_and_replay(self):
        r=self.create()
        self.assertEqual(r,self.create())
        with self.assertRaises(LeanConflict):
            self.create(meta=70)
        with self.assertRaises(LeanConflict):
            self.transition(resultado_declarado=None)
        with self.assertRaises(LeanConflict):
            self.transition(ator="DEMO-OTHER",resultado_declarado=75)
        s=Event(**event(resultado_declarado=75))
        receipt=self.store.event(s)
        self.assertEqual(receipt["estado_novo"],"em_revisao")
        self.assertIsNone(receipt["meta_atingida"])
        with self.assertRaises(LeanConflict):
            self.transition("aprovar","em_revisao")
        a=self.transition("aprovar","em_revisao","DEMO-REVISOR")
        self.assertTrue(a["meta_atingida"])
        self.assertEqual(LeanStore(self.path).event(s),receipt)
        with self.assertRaises(LeanConflict):
            self.store.event(s.model_copy(update={"resultado_declarado":76}))
        with self.assertRaises(LeanConflict):
            self.transition("cancelar","concluido")
        self.assertEqual(len(self.store.detail("DEMO-L1")["eventos"]),2)
        self.assertEqual(self.store.indicators("2027-01-01")["kaizens_meta_atingida_pct"],100)

    def test_all_waste_types_and_unmet_rejected(self):
        for i,w in enumerate(WASTES):
            self.create(codigo=f"DEMO-L{i}",desperdicio=w)
        m=self.store.indicators("2027-01-01")
        self.assertEqual(m["kaizens"],8)
        self.assertEqual(m["lean_atrasados"],8)
        self.assertIsNone(m["kaizens_meta_atingida_pct"])
        for w in WASTES:
            self.assertEqual(m["desperdicio_"+w],1)
        self.transition(resultado_declarado=81)
        self.assertFalse(self.transition("aprovar","em_revisao","DEMO-REV")["meta_atingida"])
        self.transition(codigo="DEMO-L2",resultado_declarado=70)
        self.assertIsNone(self.transition("rejeitar","em_revisao","DEMO-REV",codigo="DEMO-L2")["meta_atingida"])
        self.assertEqual(self.store.indicators("2027-01-01")["kaizens_meta_atingida_pct"],0)
        self.assertEqual(self.store.indicators("2027-01-01")["lean_atrasados"],6)

    def test_standard_revision_and_no_measurement_on_study(self):
        with self.assertRaises(LeanConflict):
            self.create("trabalho_padronizado",revisao=2)
        self.create("trabalho_padronizado")
        with self.assertRaises(LeanConflict):
            self.create("trabalho_padronizado",codigo="DEMO-L2",revisao=2)
        with self.assertRaises(LeanConflict):
            self.transition(resultado_declarado=1)
        self.transition()
        self.transition("aprovar","em_revisao","DEMO-REV")
        r=self.create("trabalho_padronizado",codigo="DEMO-L2",revisao=2)
        self.assertEqual(r["status"],"rascunho")
        self.assertEqual(self.store.detail("DEMO-L1")["estudo"]["status"],"concluido")
        self.assertEqual(self.transition("cancelar","rascunho",codigo="DEMO-L2")["estado_novo"],"cancelado")
        self.create("trabalho_padronizado",codigo="DEMO-L3",revisao=3)

    def test_concurrent_reviews_and_idempotency(self):
        self.create()
        self.transition(resultado_declarado=70)
        events=[Event(**event("aprovar","em_revisao",a)) for a in ("DEMO-R1","DEMO-R2")]
        def call(e):
            try:
                return self.store.event(e)
            except LeanConflict:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            receipts=list(pool.map(call,events))
        self.assertEqual(sum(r is not None for r in receipts),1)
        valid=events[next(i for i,r in enumerate(receipts) if r is not None)]
        with ThreadPoolExecutor(max_workers=2) as pool:
            first,second=list(pool.map(call,[valid,valid]))
        self.assertEqual(first,second)
        self.assertEqual(len(self.store.detail("DEMO-L1")["eventos"]),2)

    def test_foreign_and_missing_database(self):
        foreign=self.path.with_name("inventory.sqlite")
        InventoryStore(foreign)
        before=foreign.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError):
            LeanStore(foreign)
        self.assertEqual(foreign.read_bytes(),before)
        with self.assertRaises(LeanMissing):
            self.store.detail("DEMO-MISSING")
        with self.assertRaises(LeanMissing):
            self.transition(resultado_declarado=1)
