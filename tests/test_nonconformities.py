import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.inventory import InventoryStore
from app.nonconformities import (NCStore, NCRegister, Investigation, ActionCreate, ActionComplete,
    NCTransition, NCConflict, NCMissing, method_view)


def registration(**updates):
    return NCRegister(**{"codigo":"DEMO-NC-1","setor":"DEMO-PRODUCAO","processo":"DEMO-PROCESSO",
        "origem":"producao","severidade":"alta","ocorrencia_demo":"DEMO-DEFEITO","reportante_demo":"DEMO-REPORTANTE",
        "data_deteccao":"2026-12-27","prazo":"2027-01-31","amostra_inicial":100,
        "nao_conformes_inicial":10,"meta_ppm":20000,**updates})


class NCTests(unittest.TestCase):
    def setUp(self):
        self.tmp=TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path=Path(self.tmp.name)/"nc.sqlite"
        self.store=NCStore(self.path)
        self.record=registration()

    def common(self,cycle=1,who="DEMO-INVESTIGADOR"):
        return {"operacao_id":uuid4().hex,"codigo":self.record.codigo,"ciclo":cycle,
                "responsavel_demo":who,"confirma_simulacao":True}

    def investigation(self,cycle=1,method="5_porques",**updates):
        return Investigation(**{**self.common(cycle),"metodo":method,"categoria_causa":"metodo",
            "causa_demo":"DEMO-CAUSA","evidencia_demo":"DEMO-EVIDENCIA",
            "referencias_demo":[f"DEMO-WHY-{i}" for i in range(1,6)] if method=="5_porques" else ["DEMO-REF"],
            "data_investigacao":"2026-12-28",**updates})

    def action(self,kind,cycle=1,**updates):
        return ActionCreate(**{**self.common(cycle,"DEMO-PLANEJADOR"),"acao_codigo":"DEMO-"+kind.upper(),
            "tipo":kind,"o_que_demo":"DEMO-OQUE","por_que_demo":"DEMO-PORQUE","onde_demo":"DEMO-ONDE",
            "como_demo":"DEMO-COMO","quem_demo":"DEMO-EXECUTOR","prazo":"2027-01-10",
            "custo_estimado_centavos":100,**updates})

    def complete(self,kind,cycle=1,**updates):
        return ActionComplete(**{**self.common(cycle,"DEMO-EXECUTOR"),"acao_codigo":"DEMO-"+kind.upper(),
            "evidencia_demo":"DEMO-ACAO-EVID","data_conclusao":"2026-12-28",**updates})

    def transition(self,action,expected,cycle=1,who="DEMO-REVISOR",**updates):
        return NCTransition(**{**self.common(cycle,who),"estado_esperado":expected,"acao":action,
            "evidencia_demo":"DEMO-DECISAO","data_decisao":"2026-12-28",**updates})

    def prepare(self,cycle=1):
        self.store.investigate(self.investigation(cycle))
        for k in ("corretiva","preventiva"):
            self.store.create_action(self.action(k,cycle))
        self.store.transition(self.transition("aprovar_plano","plano_acao",cycle))
        for k in ("corretiva","preventiva"):
            self.store.complete_action(self.complete(k,cycle))
        self.store.transition(self.transition("enviar_verificacao","em_execucao",cycle))

    def test_full_lifecycle_and_dossier(self):
        first=self.store.register(self.record)
        self.assertEqual(self.store.register(self.record),first)
        self.prepare()
        result=self.store.transition(self.transition("verificar","verificacao",who="DEMO-VERIFICADOR",amostra=100,nao_conformes=2))
        self.assertEqual(result["estado_novo"],"encerrada")
        self.assertEqual(result["eficaz"],1)
        reopened=NCStore(self.path)
        self.assertEqual(reopened.list_records("encerrada")[0]["codigo"],self.record.codigo)
        details=reopened.details(self.record.codigo)
        self.assertEqual(len(details["acoes"]),2)
        view=method_view(details)
        self.assertEqual(view["investigacao_metodo"]["metodo"],"FiveWhys")
        self.assertEqual(len(view["planos_5w2h"]),2)
        self.assertFalse(view["investigacao_metodo"]["causa_confirmada"])
        self.assertEqual(reopened.indicators("2027-02-01")["verificacoes_eficazes"],1)

    def test_ineffective_reopens_cycle_and_preserves_history(self):
        self.store.register(self.record)
        self.prepare()
        fail=self.transition("verificar","verificacao",who="DEMO-VERIFICADOR",amostra=100,nao_conformes=3)
        event=self.store.transition(fail)
        self.assertEqual((event["estado_novo"],event["ciclo_novo"],event["eficaz"]),("aberta",2,0))
        self.assertEqual(self.store.transition(fail),event)
        self.assertEqual(len(self.store.details(self.record.codigo,1)["acoes"]),2)
        self.assertEqual(len(self.store.details(self.record.codigo)["acoes"]),0)
        with self.assertRaises(NCConflict):
            self.store.investigate(self.investigation(1))
        self.prepare(2)
        self.assertEqual(self.store.transition(self.transition("verificar","verificacao",2,"DEMO-VERIFICADOR",amostra=100,nao_conformes=0))["estado_novo"],"encerrada")
        counts=self.store.indicators("2027-02-01")
        self.assertEqual((counts["verificacoes_ineficazes"],counts["verificacoes_eficazes"]),(1,1))
        self.assertEqual(counts["ativas_atrasadas"],0)

    def test_cycle_cap_fails_not_closes(self):
        self.store.register(self.record)
        for cycle in range(1,6):
            self.prepare(cycle)
            e=self.store.transition(self.transition("verificar","verificacao",cycle,"DEMO-VERIFICADOR",amostra=100,nao_conformes=3))
        self.assertEqual(e["estado_novo"],"ineficaz")
        self.assertEqual(e["ciclo_novo"],5)
        with self.assertRaises(NCConflict):
            self.store.investigate(self.investigation(5))

    def test_review_guards_and_idempotency(self):
        self.store.register(self.record)
        with self.assertRaises(NCConflict):
            self.store.investigate(self.investigation(responsavel_demo=self.record.reportante_demo))
        inv=self.investigation()
        first=self.store.investigate(inv)
        self.assertEqual(first,self.store.investigate(inv))
        with self.assertRaises(NCConflict):
            self.store.investigate(inv.model_copy(update={"causa_demo":"DEMO-OTHER"}))
        with self.assertRaises(NCConflict):
            self.store.create_action(self.action("corretiva",prazo="2026-12-27"))
        a=self.action("corretiva")
        event=self.store.create_action(a)
        self.assertEqual(self.store.create_action(a),event)
        with self.assertRaises(NCConflict):
            self.store.transition(self.transition("aprovar_plano","plano_acao"))
        self.store.create_action(self.action("preventiva"))
        with self.assertRaises(NCConflict):
            self.store.transition(self.transition("aprovar_plano","plano_acao",who="DEMO-EXECUTOR"))
        self.store.transition(self.transition("aprovar_plano","plano_acao"))
        with self.assertRaises(NCConflict):
            self.store.complete_action(self.complete("corretiva",responsavel_demo="DEMO-OUTRO"))
        with self.assertRaises(NCConflict):
            self.store.transition(self.transition("enviar_verificacao","em_execucao"))
        for k in ("corretiva","preventiva"):
            c=self.complete(k)
            e=self.store.complete_action(c)
            self.assertEqual(self.store.complete_action(c),e)
        self.store.transition(self.transition("enviar_verificacao","em_execucao"))
        for who,size in [("DEMO-REVISOR",100),("DEMO-EXECUTOR",100),("DEMO-VERIFICADOR",1)]:
            with self.subTest(who=who,size=size),self.assertRaises(NCConflict):
                self.store.transition(self.transition("verificar","verificacao",who=who,amostra=size,nao_conformes=0))

    def test_exact_threshold_and_dates(self):
        self.store.register(registration(meta_ppm=3333))
        self.prepare()
        with self.assertRaises(NCConflict):
            self.store.transition(self.transition("verificar","verificacao",who="DEMO-VERIFICADOR",amostra=300,nao_conformes=1,data_decisao="2026-12-27"))
        # 1/300 is 3333.333... ppm, above 3333; must not round into a pass.
        result=self.store.transition(self.transition("verificar","verificacao",who="DEMO-VERIFICADOR",amostra=300,nao_conformes=1))
        self.assertEqual(result["eficaz"],0)

    def test_methods_partial_and_history(self):
        for i,method in enumerate(("ishikawa","8d","pdca")):
            with self.subTest(method=method):
                self.record=registration(codigo=f"DEMO-NC-{i}")
                self.store.register(self.record)
                self.store.investigate(self.investigation(method=method))
                view=method_view(self.store.details(self.record.codigo))
                self.assertEqual(view["investigacao_metodo"]["metodo"],{"ishikawa":"Ishikawa","8d":"EightD","pdca":"PDCA"}[method])
                self.assertFalse(view["metodos_completos_automaticamente"])
        h=self.store.history(limit=2)
        self.assertEqual(len(h["eventos"]),2)
        self.assertEqual(len(self.store.history(before=h["proxima_pagina"])["eventos"]),1)

    def test_concurrent_investigation_and_cancel(self):
        self.store.register(self.record)
        def attempt(data):
            try:
                if isinstance(data,Investigation):
                    self.store.investigate(data)
                else:
                    self.store.transition(data)
                return True
            except NCConflict:
                return False
        with ThreadPoolExecutor(max_workers=2) as pool:
            result=list(pool.map(attempt,[self.investigation(),self.transition("cancelar","aberta")]))
        self.assertEqual(sum(result),1)
        self.assertEqual(len(self.store.history()["eventos"]),1)

    def test_cancel_and_no_future_cycle(self):
        self.store.register(self.record)
        self.assertEqual(self.store.indicators("2027-02-01")["ativas_atrasadas"],1)
        self.assertEqual(self.store.transition(self.transition("cancelar","aberta"))["estado_novo"],"cancelada")
        self.assertEqual(self.store.indicators("2027-02-01")["ativas_atrasadas"],0)
        with self.assertRaises(NCMissing):
            self.store.details(self.record.codigo,2)
        with self.assertRaises(NCConflict):
            self.store.investigate(self.investigation())

    def test_validation_and_database_identity(self):
        for updates in ({"codigo":"private-invalid"},{"meta_ppm":100000},{"amostra_inicial":9},
                        {"prazo":"2026-01-01"},{"amostra_inicial":True}):
            with self.subTest(updates=updates),self.assertRaises(ValidationError):
                registration(**updates)
        for updates in ({"referencias_demo":["DEMO-REF"]},{"referencias_demo":["DEMO-SAME"]*5},{"confirma_simulacao":False}):
            with self.subTest(updates=updates),self.assertRaises(ValidationError):
                self.investigation(**updates)
        with self.assertRaises(ValidationError):
            self.transition("verificar","verificacao",amostra=2,nao_conformes=3)
        with self.assertRaises(ValidationError):
            self.transition("cancelar","aberta",amostra=10,nao_conformes=1)
        path=Path(self.tmp.name)/"inventory.sqlite"
        InventoryStore(path)
        with self.assertRaises(sqlite3.DatabaseError):
            NCStore(path)
