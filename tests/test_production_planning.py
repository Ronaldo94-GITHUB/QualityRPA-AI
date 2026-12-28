import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.production_planning import Shift,Order,Event,ProductionStore,PlanningConflict,PlanningMissing,readiness
from app.inventory import InventoryStore,MaterialCreate,StockMovement
from app.assets import AssetStore,AssetCreate,PreventiveCreate


def shift(**kw):
    return {"codigo":"DEMO-T1","equipamento":"DEMO-M1","data":"2027-01-02",
            "inicio_minuto":480,"fim_minuto":960,"paradas_minutos":60,"confirma_simulacao":True,**kw}


def order(**kw):
    return {"codigo":"DEMO-OP1","turno":"DEMO-T1","produto":"DEMO-PRODUTO","responsavel_demo":"DEMO-OPERADOR",
            "prioridade":"normal","prazo":"2027-01-02","demanda":100,"ciclo_seg":180,"setup_seg":600,
            "materiais":[{"codigo":"DEMO-MAT","unidade":"UN","quantidade_por_unidade":2}],
            "confirma_simulacao":True,**kw}


def event(action="aprovar",state="planejada",actor="DEMO-REVISOR",**kw):
    return {"operacao_id":uuid4().hex,"codigo":"DEMO-OP1","estado_esperado":state,
            "acao":action,"ator_demo":actor,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**kw}


class ProductionPlanningTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.path=self.folder/"pcp.sqlite"
        self.store=ProductionStore(self.path)

    def create_shift(self,**kw):
        return self.store.create_shift(Shift(**shift(**kw)))

    def create_order(self,**kw):
        return self.store.create_order(Order(**order(**kw)))

    def change(self,*args,**kw):
        return self.store.event(Event(**event(*args,**kw)))

    def test_capacity_overlap_and_replay(self):
        s=self.create_shift()
        self.assertEqual(s["capacidade_seg"],25200)
        self.assertEqual(s,self.create_shift())
        with self.assertRaises(PlanningConflict): self.create_shift(fim_minuto=900)
        with self.assertRaises(PlanningConflict): self.create_shift(codigo="DEMO-T2",inicio_minuto=900,fim_minuto=1020)
        self.create_shift(codigo="DEMO-T2",inicio_minuto=960,fim_minuto=1200)
        self.create_shift(codigo="DEMO-T3",equipamento="DEMO-M2")
        first=self.create_order()
        self.assertEqual(first,self.create_order())
        with self.assertRaises(PlanningConflict): self.create_order(demanda=99)
        self.create_order(codigo="DEMO-OP2",demanda=110,ciclo_seg=60,setup_seg=0,prioridade="alta")
        summary=self.store.detail("DEMO-T1")["resumo"]
        self.assertEqual(summary["carga_planejada_seg"],25200)
        self.assertEqual(summary["saldo_capacidade_seg"],0)
        self.assertEqual(summary["ocupacao_pct"],100)
        self.assertEqual(summary["sequencia_sugerida"],["DEMO-OP2","DEMO-OP1"])
        with self.assertRaises(PlanningConflict): self.create_order(codigo="DEMO-OP3",demanda=1)
        self.change("cancelar","planejada","DEMO-OPERADOR",codigo="DEMO-OP2")
        self.assertEqual(self.store.detail("DEMO-T1")["resumo"]["saldo_capacidade_seg"],6600)
        self.create_order(codigo="DEMO-OP3",demanda=110,ciclo_seg=60,setup_seg=0)

    def test_validation_and_dates(self):
        for data in (shift(data="2027-02-30"),shift(inicio_minuto=900,fim_minuto=800),
                     shift(paradas_minutos=480),shift(confirma_simulacao=False),shift(inicio_minuto=True)):
            with self.subTest(data=data),self.assertRaises(ValidationError): Shift(**data)
        for data in (order(demanda=0),order(ciclo_seg=0),order(codigo="REAL-OP"),order(prazo="2101-01-01"),
                     order(materiais=order()["materiais"]*2),order(materiais=[{"codigo":"DEMO-B","unidade":"UN","quantidade_por_unidade":0}]),
                     order(confirma_simulacao=False),order(private="not allowed")):
            with self.subTest(data=data),self.assertRaises(ValidationError): Order(**data)
        for data in (event(total_declarado=5),event("concluir","em_simulacao",total_declarado=1,conformes_declarados=2),
                     event("concluir","em_simulacao",total_declarado=1),event("concluir","em_simulacao",total_declarado=-1,conformes_declarados=0)):
            with self.subTest(data=data),self.assertRaises(ValidationError): Event(**data)

    def test_lifecycle_segregation_results_and_history(self):
        self.create_shift()
        self.create_order()
        self.create_order(codigo="DEMO-OP2",demanda=10,ciclo_seg=60,prazo="2027-01-01")
        with self.assertRaises(PlanningConflict): self.change(actor="DEMO-OPERADOR")
        with self.assertRaises(PlanningConflict): self.change("iniciar","planejada","DEMO-OPERADOR")
        approve=Event(**event())
        first=self.store.event(approve)
        self.assertEqual(first,ProductionStore(self.path).event(approve))
        with self.assertRaises(PlanningConflict):
            self.store.event(Event(**{**approve.model_dump(),"evidencia_demo":"DEMO-OTHER"}))
        self.change("aprovar","planejada","DEMO-REV",codigo="DEMO-OP2")
        self.change("iniciar","aprovada_simulacao","DEMO-OPERADOR")
        with self.assertRaises(PlanningConflict): self.change("iniciar","aprovada_simulacao","DEMO-OPERADOR",codigo="DEMO-OP2")
        with self.assertRaises(PlanningConflict): self.change("cancelar","em_simulacao","DEMO-OPERADOR")
        with self.assertRaises(PlanningConflict): self.change("concluir","em_simulacao","DEMO-OPERADOR",total_declarado=101,conformes_declarados=100)
        done=self.change("concluir","em_simulacao","DEMO-OPERADOR",total_declarado=98,conformes_declarados=95)
        self.assertEqual(done["resultado"],{"total":98,"conformes":95,"refugo":3,"faltam_conformes":5,"atendimento_pct":95.0})
        self.change("iniciar","aprovada_simulacao","DEMO-OPERADOR",codigo="DEMO-OP2")
        m=self.store.indicators("2027-01-03")
        self.assertEqual(m["ordens_pcp_atrasadas"],1)
        self.assertEqual(m["ordens_pcp_programadas_apos_prazo"],1)
        self.assertEqual(m["atendimento_demanda_encerrada_pct"],95)
        a=self.store.history("DEMO-OP1",limit=2)
        self.assertEqual(len(a["eventos"]),2)
        b=self.store.history("DEMO-OP1",before=a["proximo_cursor"])
        self.assertEqual(len(b["eventos"]),1)
        self.assertIsNone(b["proximo_cursor"])

    def test_concurrency_capacity(self):
        self.create_shift()
        a=Order(**order(codigo="DEMO-A"))
        b=Order(**order(codigo="DEMO-B"))
        def run(data):
            try: return ProductionStore(self.path).create_order(data)
            except PlanningConflict: return None
        with ThreadPoolExecutor(max_workers=2) as ex:
            results=list(ex.map(run,(a,b)))
        self.assertEqual(sum(r is not None for r in results),1)
        self.assertEqual(self.store.detail("DEMO-T1")["resumo"]["saldo_capacidade_seg"],6600)

    def test_read_only_readiness_units_and_missing(self):
        self.create_shift()
        self.create_order()
        self.create_shift(codigo="DEMO-T2",data="2027-01-03")
        self.create_order(codigo="DEMO-OP2",turno="DEMO-T2",demanda=10)
        s,orders=self.store.readiness_context("DEMO-T1")
        stock=self.folder/"stock.sqlite"
        assets=self.folder/"assets.sqlite"
        env={"QUALITYRPA_INVENTORY_PATH":str(stock),"QUALITYRPA_ASSETS_PATH":str(assets)}
        r=readiness(s,orders,env)
        self.assertEqual(r["materiais"]["status"],"arquivo_ausente")
        self.assertFalse(stock.exists())
        self.assertIsNone(r["manutencao"]["dados"])
        inv=InventoryStore(stock)
        inv.create(MaterialCreate(codigo="DEMO-MAT",unidade="UN",estoque_minimo=1))
        for t,q in (("entrada",200),("reserva",10)):
            inv.move(StockMovement(codigo="DEMO-MAT",operacao_id=uuid4().hex,tipo=t,quantidade=q))
        asset=AssetStore(assets)
        asset.create_asset(AssetCreate(codigo="DEMO-M1",categoria="maquina",setor="DEMO-PROD",
            localizacao="DEMO-LOCAL",criticidade="normal"))
        asset.create_plan(PreventiveCreate(codigo="DEMO-PM",equipamento="DEMO-M1",tipo="inspecao",
            periodicidade_dias=30,primeiro_vencimento="2027-01-01",duracao_minutos=30,materiais=[]))
        before=(stock.read_bytes(),assets.read_bytes())
        r=readiness(s,orders,env)
        self.assertEqual(r["materiais"]["dados"][0]["demanda_por_unidade"],{"UN":220})
        self.assertEqual(r["materiais"]["dados"][0]["falta"],30)
        self.assertEqual(r["manutencao"]["dados"]["preventivas_ate_turno"],1)
        self.assertFalse(r["capacidade_recalculada_por_pcm"])
        self.assertEqual(before,(stock.read_bytes(),assets.read_bytes()))
        self.create_order(codigo="DEMO-OP3",turno="DEMO-T2",demanda=1,
                          materiais=[{"codigo":"DEMO-MAT","unidade":"KG","quantidade_por_unidade":1}])
        _,orders=self.store.readiness_context("DEMO-T1")
        row=readiness(s,orders,env)["materiais"]["dados"][0]
        self.assertEqual(row["situacao"],"unidade_incompativel")
        self.assertIsNone(row["falta"])
        self.assertEqual(readiness(s,orders,{**env,"QUALITYRPA_ADMIN_PATH":str(stock)})["materiais"]["status"],"colisao_de_caminho")
        self.assertEqual(readiness(s,orders,{"QUALITYRPA_INVENTORY_PATH":str(assets)})["materiais"]["status"],"indisponivel")
        self.assertEqual(readiness(s,orders,{})["materiais"]["status"],"nao_configurada")

    def test_foreign_preserved_and_missing(self):
        with self.assertRaises(PlanningMissing): self.store.detail("DEMO-NONE")
        with self.assertRaises(PlanningMissing): self.create_order()
        with self.assertRaises(PlanningMissing): self.store.history("DEMO-NONE")
        foreign=self.folder/"foreign.sqlite"
        with closing(sqlite3.connect(foreign)) as db,db:
            db.execute("CREATE TABLE private(value TEXT)")
            db.execute("INSERT INTO private VALUES ('keep')")
        before=foreign.read_bytes()
        with self.assertRaises(sqlite3.DatabaseError): ProductionStore(foreign)
        self.assertEqual(before,foreign.read_bytes())
