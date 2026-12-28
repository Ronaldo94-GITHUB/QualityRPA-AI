import sqlite3
import unittest
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import TemporaryDirectory
from uuid import uuid4

from pydantic import ValidationError
from app.projects import Project, ActionPlan, Change, ProjectStore, ProjectConflict, ProjectMissing, PHASES
from app.inventory import InventoryStore


def plan(**changes):
    return {"codigo":"DEMO-PROJ-1","setor":"DEMO-QUALIDADE","responsavel_demo":"DEMO-GESTOR",
            "objetivo_demo":"DEMO-OBJ","prioridade":"normal","metodo":"pdca","data_inicio":"2026-12-27",
            "prazo":"2027-01-10","indicador":"tempo_minutos","baseline":100,"meta":80,
            "confirma_simulacao":True,**changes}


def task(phase, i, **changes):
    return {"projeto":"DEMO-PROJ-1","codigo":f"DEMO-T{i}","fase":phase,
            "o_que_demo":"DEMO-OQUE","por_que_demo":"DEMO-PORQUE","onde_demo":"DEMO-ONDE",
            "responsavel_demo":"DEMO-RESP","como_demo":"DEMO-COMO","prazo":"2027-01-05",
            "custo_estimado_centavos":100,"confirma_simulacao":True,**changes}


def event(action,state,phase,actor="DEMO-GESTOR",**changes):
    return {"operacao_id":uuid4().hex,"projeto":"DEMO-PROJ-1","acao":action,
            "estado_esperado":state,"fase_esperada":phase,"ator_demo":actor,"evidencia_demo":"DEMO-EVID",
            "data_evento":"2026-12-28","confirma_simulacao":True,**changes}


class ProjectTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"projects.sqlite"
        self.store=ProjectStore(self.path)
        self.store.create_project(Project(**plan()))

    def execute(self,*args,**kw):
        return self.store.change(Change(**event(*args,**kw)))

    def tasks(self,method="pdca"):
        for i,phase in enumerate(PHASES[method],1):
            self.store.create_task(ActionPlan(**task(phase,i)))

    def test_validation_and_immutable_plans(self):
        p=Project(**plan())
        self.assertEqual(self.store.create_project(p),self.store.details(p.codigo)["projeto"])
        for changes in ({"meta":105},{"data_inicio":"2026-02-30"},{"prazo":"2026-12-26"},
                        {"objetivo_demo":"private-text"},{"confirma_simulacao":False},
                        {"indicador":"defeitos_ppm","baseline":2000000}):
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                Project(**plan(**changes))
        with self.assertRaises(ProjectConflict):
            self.store.create_project(Project(**plan(meta=70)))
        with self.assertRaises(ProjectConflict):
            self.store.create_task(ActionPlan(**task("definir",1)))
        with self.assertRaises(ProjectConflict):
            self.store.create_task(ActionPlan(**task("planejar",1,prazo="2027-01-11")))
        with self.assertRaises(ProjectConflict):
            self.execute("iniciar_projeto","planejado","planejar")
        self.tasks()
        t=ActionPlan(**task("planejar",1))
        self.assertEqual(self.store.create_task(t),self.store.details("DEMO-PROJ-1")["tarefas"][0])
        with self.assertRaises(ProjectConflict):
            self.store.create_task(ActionPlan(**task("planejar",1,custo_estimado_centavos=101)))

    def test_pdca_fases_kanban_review_and_replay(self):
        self.tasks()
        with self.assertRaises(ProjectConflict):
            self.execute("iniciar_projeto","planejado","planejar","DEMO-OTHER")
        start=Change(**event("iniciar_projeto","planejado","planejar"))
        original=self.store.change(start)
        self.assertEqual(ProjectStore(self.path).change(start),original)
        with self.assertRaises(ProjectConflict):
            self.store.change(start.model_copy(update={"evidencia_demo":"DEMO-DIF"}))
        with self.assertRaises(ProjectConflict):
            self.store.create_task(ActionPlan(**task("planejar",9)))
        with self.assertRaises(ProjectConflict):
            self.execute("avancar_fase","em_execucao","planejar")
        with self.assertRaises(ProjectConflict):
            self.execute("iniciar_tarefa","em_execucao","planejar","DEMO-RESP",tarefa="DEMO-T2",estado_tarefa_esperado="a_fazer")
        for i,phase in enumerate(PHASES["pdca"],1):
            t=f"DEMO-T{i}"
            with self.assertRaises(ProjectConflict):
                self.execute("concluir_tarefa","em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado="em_andamento")
            with self.assertRaises(ProjectConflict):
                self.execute("iniciar_tarefa","em_execucao",phase,"DEMO-OUTRO",tarefa=t,estado_tarefa_esperado="a_fazer")
            self.execute("iniciar_tarefa","em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado="a_fazer")
            self.execute("concluir_tarefa","em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado="em_andamento")
            if i<4:
                self.execute("avancar_fase","em_execucao",phase)
        self.execute("enviar_revisao","em_execucao","agir",medicao=75)
        for actor in ("DEMO-GESTOR","DEMO-RESP"):
            with self.assertRaises(ProjectConflict):
                self.execute("aprovar","em_revisao","agir",actor)
        self.execute("aprovar","em_revisao","agir","DEMO-REVISOR")
        d=self.store.details("DEMO-PROJ-1")
        self.assertEqual(d["projeto"]["status"],"concluido")
        self.assertEqual(d["projeto"]["fases_concluidas"],list(PHASES["pdca"]))
        self.assertEqual(d["projeto"]["resultado"]["ganho_direcional"],25)
        self.assertEqual(d["projeto"]["resultado"]["melhoria_pct"],25)
        self.assertFalse(d["projeto"]["resultado"]["ganho_financeiro_real"])
        self.assertTrue(all(t["status"]=="concluida" for t in d["tarefas"]))
        m=self.store.indicators("2027-01-11")
        self.assertEqual((m["metas_atingidas_pct"],m["tarefas_concluidas"],m["atrasados"]),(100,4,0))
        page=self.store.history("DEMO-PROJ-1",limit=3)
        older=self.store.history("DEMO-PROJ-1",before=page["proximo_cursor"],limit=100)
        ids=[e["sequencia"] for e in page["eventos"]+older["eventos"]]
        self.assertEqual(ids,list(range(14,0,-1)))
        with self.assertRaises(ProjectConflict):
            self.execute("cancelar","concluido","agir")

    def test_dmaic_negative_and_review_rejected(self):
        path=self.path.parent/"dmaic.sqlite"
        self.store=ProjectStore(path)
        self.store.create_project(Project(**plan(metodo="dmaic",indicador="produtividade_un_h",baseline=100,meta=120)))
        self.tasks("dmaic")
        self.execute("iniciar_projeto","planejado","definir")
        for i,phase in enumerate(PHASES["dmaic"],1):
            t=f"DEMO-T{i}"
            self.execute("iniciar_tarefa","em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado="a_fazer")
            self.execute("concluir_tarefa","em_execucao",phase,"DEMO-RESP",tarefa=t,estado_tarefa_esperado="em_andamento")
            if i<5:self.execute("avancar_fase","em_execucao",phase)
        self.execute("enviar_revisao","em_execucao","controlar",medicao=90)
        self.assertFalse(self.store.details("DEMO-PROJ-1")["projeto"]["resultado"]["meta_atingida"])
        self.assertEqual(self.store.details("DEMO-PROJ-1")["projeto"]["resultado"]["ganho_direcional"],-10)
        self.execute("rejeitar","em_revisao","controlar","DEMO-REVISOR")
        self.assertIsNone(self.store.indicators("2027-01-11")["metas_atingidas_pct"])

    def test_concurrent_and_cancelled(self):
        self.tasks()
        a=Change(**event("iniciar_projeto","planejado","planejar"))
        b=Change(**event("iniciar_projeto","planejado","planejar"))
        def apply(x):
            try:return ProjectStore(self.path).change(x)
            except ProjectConflict:return None
        with ThreadPoolExecutor(max_workers=4) as pool:
            replies=list(pool.map(apply,[a,a,b,b]))
        self.assertEqual(len({r["operacao_id"] for r in replies if r}),1)
        self.assertEqual(len(self.store.history("DEMO-PROJ-1")["eventos"]),1)
        self.assertEqual(self.store.indicators("2027-01-11")["tarefas_atrasadas"],4)
        with self.assertRaises(ProjectConflict):
            self.execute("cancelar","em_execucao","planejar","DEMO-RESP")
        self.execute("cancelar","em_execucao","planejar")
        self.assertEqual(self.store.indicators("2027-01-11")["tarefas_atrasadas"],0)

    def test_dates_and_ledger_identity(self):
        self.store.create_task(ActionPlan(**task("planejar",1,prazo="2027-01-06")))
        for i,phase in enumerate(PHASES["pdca"][1:],2):
            self.store.create_task(ActionPlan(**task(phase,i)))
        with self.assertRaises(ProjectConflict):
            self.execute("iniciar_projeto","planejado","planejar")
        with self.assertRaises(ProjectMissing):
            self.store.details("DEMO-INEXISTENTE")
        old=self.path.parent/"inventory.sqlite"
        InventoryStore(old)
        before=old.read_bytes()
        with self.assertRaises(sqlite3.Error):
            ProjectStore(old)
        self.assertEqual(old.read_bytes(),before)
