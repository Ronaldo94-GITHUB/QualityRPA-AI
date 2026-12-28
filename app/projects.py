"""IND11: synthetic projects, methodology gates, 5W2H and review-only outcomes."""
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, Priority, checked_date
from app.quality_audits import Simulation, OperationID

APP_ID = 0x51525048
MAX_PROJECTS, MAX_TASKS = 200, 40
PHASES = {"pdca":("planejar","executar","verificar","agir"),
          "dmaic":("definir","medir","analisar","melhorar","controlar")}
Phase = Literal["planejar","executar","verificar","agir","definir","medir","analisar","melhorar","controlar"]
ProjectState = Literal["planejado","em_execucao","em_revisao","concluido","rejeitado","cancelado"]
TaskState = Literal["a_fazer","em_andamento","concluida"]
Metric = Literal["tempo_minutos","defeitos_ppm","produtividade_un_h","custo_estimado_centavos"]
Quantity = Annotated[int,Field(ge=0,le=1_000_000_000)]
TERMINAL = {"concluido","rejeitado","cancelado"}


class ProjectConflict(ValueError):
    pass


class ProjectMissing(ValueError):
    pass


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)


def valid_metric_value(metric,value):
    return metric!="defeitos_ppm" or value<=1_000_000


def improvement(metric,baseline,measurement,target):
    # A positive delta is beneficial in either direction. No money is posted.
    higher=metric=="produtividade_un_h"
    delta=(measurement-baseline) if higher else (baseline-measurement)
    return {"indicador":metric,"baseline":baseline,"meta":target,"medicao":measurement,
            "ganho_direcional":delta,"melhoria_pct":round(100*delta/baseline,2) if baseline else None,
            "meta_atingida":measurement>=target if higher else measurement<=target,
            "medicao_verificada":False,"ganho_financeiro_real":False}


class Project(Simulation):
    codigo: Code
    setor: Code
    responsavel_demo: Code
    objetivo_demo: Code
    prioridade: Priority
    metodo: Literal["pdca","dmaic"]
    data_inicio: DateText
    prazo: DateText
    indicador: Metric
    baseline: Quantity
    meta: Quantity

    @field_validator("data_inicio","prazo")
    @classmethod
    def date(cls,value):
        return checked_date(value)

    @model_validator(mode="after")
    def validate_plan(self):
        higher=self.indicador=="produtividade_un_h"
        if (self.prazo<self.data_inicio or
            not valid_metric_value(self.indicador,self.baseline) or not valid_metric_value(self.indicador,self.meta) or
            (self.meta<=self.baseline if higher else self.meta>=self.baseline)):
            raise ValueError("Invalid dates or directional improvement target")
        return self


class ActionPlan(Simulation):
    projeto: Code
    codigo: Code
    fase: Phase
    o_que_demo: Code
    por_que_demo: Code
    onde_demo: Code
    responsavel_demo: Code
    como_demo: Code
    prazo: DateText
    custo_estimado_centavos: Quantity

    @field_validator("prazo")
    @classmethod
    def date(cls,value):
        return checked_date(value)


class Change(Simulation):
    operacao_id: OperationID
    projeto: Code
    estado_esperado: ProjectState
    fase_esperada: Phase
    acao: Literal["iniciar_projeto","iniciar_tarefa","concluir_tarefa","avancar_fase","enviar_revisao","aprovar","rejeitar","cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText
    tarefa: Code | None = None
    estado_tarefa_esperado: TaskState | None = None
    medicao: Quantity | None = None

    @field_validator("data_evento")
    @classmethod
    def date(cls,value):
        return checked_date(value)

    @model_validator(mode="after")
    def fields_for_action(self):
        is_task=self.acao in {"iniciar_tarefa","concluir_tarefa"}
        if is_task!=(self.tarefa is not None) or is_task!=(self.estado_tarefa_esperado is not None):
            raise ValueError("Task action requires task and expected state exclusively")
        if (self.acao=="enviar_revisao")!=(self.medicao is not None):
            raise ValueError("Measurement required only when submitting final review")
        return self


def project_metrics(db, reference):
    states={x:0 for x in ("planejado","em_execucao","em_revisao","concluido","rejeitado","cancelado")}
    tasks={x:0 for x in ("a_fazer","em_andamento","concluida")}
    overdue=task_overdue=attained=0
    for (raw,) in db.execute("SELECT registro FROM improvement_projects LIMIT 201"):
        r=json.loads(raw)
        state=r["status"]
        states[state]+=1
        if sum(states.values())>MAX_PROJECTS:
            raise ValueError("Project count outside supported scope")
        if state not in TERMINAL and r["prazo"]<reference:
            overdue+=1
        if state=="concluido" and r["resultado"]["meta_atingida"] is True:
            attained+=1
    for (raw,project_raw) in db.execute("""SELECT t.registro,p.registro FROM improvement_tasks t
        JOIN improvement_projects p ON t.projeto=p.codigo LIMIT 8001"""):
        t,p=json.loads(raw),json.loads(project_raw)
        tasks[t["status"]]+=1
        if sum(tasks.values())>MAX_PROJECTS*MAX_TASKS:
            raise ValueError("Task count outside supported scope")
        if p["status"] not in TERMINAL and t["status"]!="concluida" and t["prazo"]<reference:
            task_overdue+=1
    complete=states["concluido"]
    return {"projetos":sum(states.values()),"planejados":states["planejado"],"em_execucao":states["em_execucao"],
            "em_revisao":states["em_revisao"],"concluidos":complete,"rejeitados":states["rejeitado"],
            "cancelados":states["cancelado"],"atrasados":overdue,"tarefas_total":sum(tasks.values()),
            "tarefas_a_fazer":tasks["a_fazer"],"tarefas_em_andamento":tasks["em_andamento"],
            "tarefas_concluidas":tasks["concluida"],"tarefas_atrasadas":task_overdue,
            "metas_atingidas":attained,"metas_atingidas_pct":round(100*attained/complete,2) if complete else None}


class ProjectStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            app_id=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={x[0] for x in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if app_id==APP_ID and version==1:
                if not {"improvement_projects","improvement_tasks","improvement_events"}<=tables:
                    raise sqlite3.DatabaseError("Invalid project schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new project database")
            db.execute("""CREATE TABLE improvement_projects(codigo TEXT PRIMARY KEY,
                original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE improvement_tasks(projeto TEXT NOT NULL,codigo TEXT NOT NULL,
                original TEXT NOT NULL,registro TEXT NOT NULL, PRIMARY KEY(projeto,codigo),
                FOREIGN KEY(projeto) REFERENCES improvement_projects(codigo))""")
            db.execute("""CREATE TABLE improvement_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT UNIQUE NOT NULL,projeto TEXT NOT NULL,payload TEXT NOT NULL,resultado TEXT NOT NULL,
                FOREIGN KEY(projeto) REFERENCES improvement_projects(codigo))""")
            db.execute("CREATE INDEX improvement_history ON improvement_events(projeto,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db,db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _project(db,code):
        row=db.execute("SELECT registro FROM improvement_projects WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise ProjectMissing("Project not registered")
        return json.loads(row[0])

    @staticmethod
    def _tasks(db,code):
        return [json.loads(r[0]) for r in db.execute("SELECT registro FROM improvement_tasks WHERE projeto=? ORDER BY codigo",(code,))]

    def create_project(self,data):
        original=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT original,registro FROM improvement_projects WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old["original"]!=original:
                    raise ProjectConflict("Project code already registered differently")
                return json.loads(old["registro"])
            if db.execute("SELECT count(*) FROM improvement_projects").fetchone()[0]>=MAX_PROJECTS:
                raise ProjectConflict("Demonstration project limit")
            record={**data.model_dump(mode="json"),"status":"planejado","fase_atual":PHASES[data.metodo][0],
                    "fases_concluidas":[],"resultado":None,"ultima_data":data.data_inicio,
                    "revisor_demo":None,"data_encerramento":None,"criado_em":now()}
            saved=canonical(record)
            db.execute("INSERT INTO improvement_projects VALUES (?,?,?)",(data.codigo,original,saved))
            return json.loads(saved)

    def create_task(self,data):
        original=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            p=self._project(db,data.projeto)
            old=db.execute("SELECT original,registro FROM improvement_tasks WHERE projeto=? AND codigo=?",(data.projeto,data.codigo)).fetchone()
            if old:
                if old["original"]!=original:
                    raise ProjectConflict("Task code already registered differently")
                return json.loads(old["registro"])
            if p["status"]!="planejado" or data.fase not in PHASES[p["metodo"]] or not p["data_inicio"]<=data.prazo<=p["prazo"]:
                raise ProjectConflict("Only planned tasks within project phases and date range")
            if db.execute("SELECT count(*) FROM improvement_tasks WHERE projeto=?",(data.projeto,)).fetchone()[0]>=MAX_TASKS:
                raise ProjectConflict("Demonstration task limit")
            record={**data.model_dump(mode="json"),"status":"a_fazer","data_inicio":None,"data_conclusao":None,
                    "evidencia_demo":None,"criado_em":now()}
            saved=canonical(record)
            db.execute("INSERT INTO improvement_tasks VALUES (?,?,?,?)",(data.projeto,data.codigo,original,saved))
            return json.loads(saved)

    def list_projects(self,status=None):
        with self.connection() as db:
            rows=[json.loads(r[0]) for r in db.execute("SELECT registro FROM improvement_projects ORDER BY codigo")]
        return [r for r in rows if status is None or r["status"]==status]

    def details(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"projeto":self._project(db,code),"tarefas":self._tasks(db,code)}

    def change(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT payload,resultado FROM improvement_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
            if old:
                if old["payload"]!=payload:
                    raise ProjectConflict("Operation ID reused differently")
                return json.loads(old["resultado"])
            p=self._project(db,data.projeto)
            tasks=self._tasks(db,data.projeto)
            state,phase=p["status"],p["fase_atual"]
            if (state!=data.estado_esperado or phase!=data.fase_esperada or state in TERMINAL or data.data_evento<p["ultima_data"]):
                raise ProjectConflict("State, phase or chronological conflict")
            owner=data.ator_demo==p["responsavel_demo"]
            order=PHASES[p["metodo"]]
            current=[t for t in tasks if t["fase"]==phase]
            complete=bool(current) and all(t["status"]=="concluida" for t in current)
            task_new=None
            if data.acao=="iniciar_projeto" and state=="planejado" and owner:
                if {t["fase"] for t in tasks}!=set(order):
                    raise ProjectConflict("Every methodology phase requires a planned task")
                for earlier,later in zip(order,order[1:]):
                    if max(t["prazo"] for t in tasks if t["fase"]==earlier)>min(t["prazo"] for t in tasks if t["fase"]==later):
                        raise ProjectConflict("Phase task deadlines must be chronologically ordered")
                p["status"]="em_execucao"
            elif data.acao in {"iniciar_tarefa","concluir_tarefa"} and state=="em_execucao":
                t=next((x for x in current if x["codigo"]==data.tarefa),None)
                expected,target=("a_fazer","em_andamento") if data.acao=="iniciar_tarefa" else ("em_andamento","concluida")
                if not t or t["status"]!=expected or data.estado_tarefa_esperado!=expected or t["responsavel_demo"]!=data.ator_demo:
                    raise ProjectConflict("Task phase, state or declared owner conflict")
                t["status"]=target
                t["evidencia_demo"]=data.evidencia_demo
                t["data_inicio" if target=="em_andamento" else "data_conclusao"]=data.data_evento
                db.execute("UPDATE improvement_tasks SET registro=? WHERE projeto=? AND codigo=?",(canonical(t),data.projeto,t["codigo"]))
                task_new=target
            elif data.acao=="avancar_fase" and state=="em_execucao" and owner and complete and phase!=order[-1]:
                p["fases_concluidas"].append(phase)
                p["fase_atual"]=order[order.index(phase)+1]
            elif data.acao=="enviar_revisao" and state=="em_execucao" and owner and complete and phase==order[-1]:
                if not valid_metric_value(p["indicador"],data.medicao):
                    raise ProjectConflict("Measurement outside indicator range")
                p["fases_concluidas"].append(phase)
                p["resultado"]=improvement(p["indicador"],p["baseline"],data.medicao,p["meta"])
                p["status"]="em_revisao"
            elif data.acao in {"aprovar","rejeitar"} and state=="em_revisao" and not owner and data.ator_demo not in {t["responsavel_demo"] for t in tasks}:
                p["status"]="concluido" if data.acao=="aprovar" else "rejeitado"
                p["revisor_demo"]=data.ator_demo
            elif data.acao=="cancelar" and owner:
                p["status"]="cancelado"
            else:
                raise ProjectConflict("Action blocked by methodology or declared role")
            p["ultima_data"]=data.data_evento
            if p["status"] in TERMINAL:
                p["data_encerramento"]=data.data_evento
            db.execute("UPDATE improvement_projects SET registro=? WHERE codigo=?",(canonical(p),data.projeto))
            event={**data.model_dump(mode="json"),"estado_novo":p["status"],"fase_nova":p["fase_atual"],
                   "estado_tarefa_novo":task_new,"registrado_em":now()}
            cursor=db.execute("INSERT INTO improvement_events(operacao_id,projeto,payload,resultado) VALUES (?,?,?,?)",
                              (data.operacao_id,data.projeto,payload,canonical(event)))
            event["sequencia"]=cursor.lastrowid
            saved=canonical(event)
            db.execute("UPDATE improvement_events SET resultado=? WHERE sequencia=?",(saved,cursor.lastrowid))
            return json.loads(saved)

    def history(self,code,before=None,limit=100):
        if not 1<=limit<=100:
            raise ValueError("Invalid limit")
        with self.connection() as db:
            db.execute("BEGIN")
            self._project(db,code)
            rows=db.execute("""SELECT resultado FROM improvement_events WHERE projeto=? AND sequencia<?
                ORDER BY sequencia DESC LIMIT ?""",(code,before if before is not None else 9223372036854775807,limit+1)).fetchall()
            events=[json.loads(r[0]) for r in rows[:limit]]
            return {"eventos":events,"proximo_cursor":events[-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return project_metrics(db,reference)
