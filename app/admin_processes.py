"""IND09: synthetic administrative process catalog, sequential tasks and SLA."""
import json
import sqlite3
import time
from contextlib import closing, contextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, Priority, checked_date
from app.quality_audits import Simulation, Strict, OperationID

APP_ID = 0x51525047
MAX_PROCESSES = 100
MAX_REQUESTS = 500
State = Literal["aberta", "em_execucao", "em_revisao", "concluida", "rejeitada", "cancelada"]
Category = Literal["administrativo", "compras", "rh", "documental", "financeiro", "atendimento"]
Days = Annotated[int, Field(ge=0, le=90)]
TERMINAL = {"concluida", "rejeitada", "cancelada"}


class AdminConflict(ValueError):
    pass


class AdminMissing(ValueError):
    pass


class Task(Strict):
    codigo: Code
    responsavel_demo: Code
    tipo: Literal["conferencia", "analise", "registro", "revisao", "encaminhamento"]
    prazo_dias: Days


class Process(Simulation):
    codigo: Code
    setor: Code
    categoria: Category
    prioridade: Priority
    sla_dias: Annotated[int, Field(ge=1, le=90)]
    tarefas: list[Task] = Field(min_length=1, max_length=8)

    @model_validator(mode="after")
    def task_sequence(self):
        codes = [t.codigo for t in self.tarefas]
        days = [t.prazo_dias for t in self.tarefas]
        if len(set(codes)) != len(codes) or days != sorted(days) or days[-1] > self.sla_dias:
            raise ValueError("Task codes and deadlines must be unique and ordered within SLA")
        return self


class Request(Simulation):
    codigo: Code
    processo: Code
    solicitante_demo: Code
    data_abertura: DateText

    @field_validator("data_abertura")
    @classmethod
    def verify_date(cls, value):
        return checked_date(value)


class Transition(Simulation):
    operacao_id: OperationID
    codigo: Code
    estado_esperado: State
    acao: Literal["aprovar", "concluir_tarefa", "aprovar_final", "rejeitar", "cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText
    tarefa: Code | None = None

    @field_validator("data_evento")
    @classmethod
    def verify_date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def task_reference(self):
        if (self.acao == "concluir_tarefa") != (self.tarefa is not None):
            raise ValueError("Task required only for task completion")
        return self


def dump(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def add_days(value, days):
    try:
        return checked_date((date.fromisoformat(value) + timedelta(days=days)).isoformat())
    except (ValueError, OverflowError):
        raise AdminConflict("Deadline outside demonstration range")


def process_map(process):
    tasks = [t["codigo"] for t in process["tarefas"]]
    nodes = [{"id":"inicio","tipo":"inicio"}, {"id":"aprovacao","tipo":"decisao"},
             *({"id":t,"tipo":"tarefa"} for t in tasks),
             {"id":"revisao","tipo":"decisao"}, {"id":"fim","tipo":"fim"},
             {"id":"rejeitada","tipo":"fim"}, {"id":"cancelada","tipo":"fim"}]
    flow = ["inicio","aprovacao",*tasks,"revisao","fim"]
    edges = [{"de":a,"para":b,"condicao":"aprovar" if a in {"aprovacao","revisao"} else "seguir"}
             for a,b in zip(flow,flow[1:])]
    edges += [{"de":n,"para":"rejeitada","condicao":"rejeitar"} for n in ("aprovacao","revisao")]
    edges += [{"de":n,"para":"cancelada","condicao":"cancelar"} for n in ("aprovacao",*tasks,"revisao")]
    return {"tipo":"bpmn_simplificada","nos":nodes,"arestas":edges}


class AdminStore:
    def __init__(self,path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if app_id == APP_ID and version == 1:
                if not {"admin_processes", "admin_requests", "admin_events"} <= tables:
                    raise sqlite3.DatabaseError("Invalid admin schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not an empty admin database")
            db.execute("CREATE TABLE admin_processes(codigo TEXT PRIMARY KEY, definicao TEXT NOT NULL)")
            db.execute("""CREATE TABLE admin_requests(codigo TEXT PRIMARY KEY, processo TEXT NOT NULL,
                original TEXT NOT NULL, registro TEXT NOT NULL,
                FOREIGN KEY(processo) REFERENCES admin_processes(codigo))""")
            db.execute("""CREATE TABLE admin_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT UNIQUE NOT NULL, codigo TEXT NOT NULL, payload TEXT NOT NULL,
                resultado TEXT NOT NULL, FOREIGN KEY(codigo) REFERENCES admin_requests(codigo))""")
            db.execute("CREATE INDEX admin_event_request ON admin_events(codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _record(db,table,column,code):
        # Internal constants only; no caller-controlled SQL identifiers.
        row = db.execute(f"SELECT {column} FROM {table} WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise AdminMissing("Record not registered")
        return json.loads(row[0])

    def create_process(self, data):
        value = data.model_dump(mode="json")
        raw = dump(value)
        with self.transaction() as db:
            old = db.execute("SELECT definicao FROM admin_processes WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old[0] != raw:
                    raise AdminConflict("Immutable process code")
                return value
            if db.execute("SELECT count(*) FROM admin_processes").fetchone()[0] >= MAX_PROCESSES:
                raise AdminConflict("Demonstration process limit")
            db.execute("INSERT INTO admin_processes VALUES (?,?)",(data.codigo,raw))
        return value

    def processes(self):
        with self.connection() as db:
            return [json.loads(r[0]) for r in db.execute("SELECT definicao FROM admin_processes ORDER BY codigo")]

    def map(self, code):
        with self.connection() as db:
            return process_map(self._record(db,"admin_processes","definicao",code))

    def create_request(self,data):
        raw = dump(data.model_dump(mode="json"))
        with self.transaction() as db:
            old = db.execute("SELECT original,registro FROM admin_requests WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old[0] != raw:
                    raise AdminConflict("Immutable request code")
                return json.loads(old[1])
            if db.execute("SELECT count(*) FROM admin_requests").fetchone()[0] >= MAX_REQUESTS:
                raise AdminConflict("Demonstration request limit")
            process = self._record(db,"admin_processes","definicao",data.processo)
            record = {**data.model_dump(mode="json"),"setor":process["setor"],"categoria":process["categoria"],
                      "prioridade":process["prioridade"],"prazo":add_days(data.data_abertura,process["sla_dias"]),
                      "status":"aberta","ultima_data":data.data_abertura,"data_encerramento":None,
                      "aprovador_demo":None,"revisor_final_demo":None,"criado_em":now(),
                      "tarefas":[{**t,"prazo":add_days(data.data_abertura,t["prazo_dias"]),
                                  "status":"pendente","data_conclusao":None,"evidencia_demo":None}
                                 for t in process["tarefas"]]}
            db.execute("INSERT INTO admin_requests VALUES (?,?,?,?)",(data.codigo,data.processo,raw,dump(record)))
            return record

    def details(self,code):
        with self.connection() as db:
            return self._record(db,"admin_requests","registro",code)

    def requests(self,status=None):
        with self.connection() as db:
            records = [json.loads(r[0]) for r in db.execute("SELECT registro FROM admin_requests ORDER BY codigo")]
        return [r for r in records if status is None or r["status"] == status]

    def transition(self,data):
        payload = dump(data.model_dump(mode="json"))
        with self.transaction() as db:
            replay = db.execute("SELECT payload,resultado FROM admin_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
            if replay:
                if replay[0] != payload:
                    raise AdminConflict("Operation ID conflict")
                return json.loads(replay[1])
            record = self._record(db,"admin_requests","registro",data.codigo)
            state = record["status"]
            if state != data.estado_esperado or state in TERMINAL or data.data_evento < record["ultima_data"]:
                raise AdminConflict("State or chronological conflict")
            reviewers_excluded = {record["solicitante_demo"],*(t["responsavel_demo"] for t in record["tarefas"])}
            if data.acao == "aprovar" and state == "aberta" and data.ator_demo not in reviewers_excluded:
                new = "em_execucao"
                record["aprovador_demo"] = data.ator_demo
            elif data.acao == "concluir_tarefa" and state == "em_execucao":
                task = next((t for t in record["tarefas"] if t["status"] == "pendente"),None)
                if not task or task["codigo"] != data.tarefa or task["responsavel_demo"] != data.ator_demo:
                    raise AdminConflict("Expected next task and designated synthetic owner required")
                task.update(status="concluida",data_conclusao=data.data_evento,evidencia_demo=data.evidencia_demo)
                new = "em_revisao" if all(t["status"] == "concluida" for t in record["tarefas"]) else state
            elif (data.acao == "aprovar_final" and state == "em_revisao"
                  and data.ator_demo not in reviewers_excluded | {record["aprovador_demo"]}):
                new = "concluida"
                record["revisor_final_demo"] = data.ator_demo
            elif (data.acao == "rejeitar" and state in {"aberta","em_revisao"}
                  and data.ator_demo not in reviewers_excluded | {record["aprovador_demo"]}):
                new = "rejeitada"
            elif data.acao == "cancelar" and data.ator_demo == record["solicitante_demo"]:
                new = "cancelada"
            else:
                raise AdminConflict("Transition or synthetic actor not permitted")
            record.update(status=new,ultima_data=data.data_evento)
            if new in TERMINAL:
                record["data_encerramento"] = data.data_evento
            event = {**data.model_dump(mode="json"),"estado_novo":new,"registrado_em":now()}
            db.execute("UPDATE admin_requests SET registro=? WHERE codigo=?",(dump(record),data.codigo))
            cur = db.execute("INSERT INTO admin_events(operacao_id,codigo,payload,resultado) VALUES (?,?,?,?)",
                             (data.operacao_id,data.codigo,payload,dump(event)))
            event["sequencia"] = cur.lastrowid
            result = dump(event)
            db.execute("UPDATE admin_events SET resultado=? WHERE sequencia=?",(result,cur.lastrowid))
            # Return the persisted representation on both the first response and
            # replay, preserving the exact serialized HTTP response ordering.
            return json.loads(result)

    def history(self,code,before=None,limit=100):
        if not 1<=limit<=100:
            raise ValueError("Invalid limit")
        with self.connection() as db:
            self._record(db,"admin_requests","registro",code)
            rows = db.execute("""SELECT resultado FROM admin_events WHERE codigo=?
                AND sequencia<? ORDER BY sequencia DESC LIMIT ?""",
                (code,before if before is not None else 9223372036854775807,limit+1)).fetchall()
        events = [json.loads(r[0]) for r in rows[:limit]]
        return {"eventos":events,"proximo_cursor":events[-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self,reference):
        checked_date(reference)
        # Snapshot as-of date: replay only transitions at or before reference.
        with self.connection() as db:
            db.execute("BEGIN")
            originals = db.execute("SELECT original,registro FROM admin_requests").fetchall()
            events = [json.loads(r[0]) for r in db.execute("SELECT resultado FROM admin_events ORDER BY sequencia")]
        by_code = {}
        for row in originals:
            r = json.loads(row["registro"])
            if r["data_abertura"] <= reference:
                by_code[r["codigo"]] = {"status":"aberta","prazo":r["prazo"],"fechamento":None}
        for e in events:
            if e["codigo"] in by_code and e["data_evento"] <= reference:
                r = by_code[e["codigo"]]
                r["status"] = e["estado_novo"]
                if r["status"] in TERMINAL:
                    r["fechamento"] = e["data_evento"]
        states = {s:0 for s in ("aberta","em_execucao","em_revisao","concluida","rejeitada","cancelada")}
        overdue = on_time = completed = 0
        for r in by_code.values():
            states[r["status"]] += 1
            if r["status"] not in TERMINAL and r["prazo"] < reference:
                overdue += 1
            if r["status"] == "concluida":
                completed += 1
                on_time += r["fechamento"] <= r["prazo"]
        return {"data_referencia":reference,"total":len(by_code),"estados":states,"abertas_atrasadas":overdue,
                "concluidas_no_prazo":on_time,"concluidas_atrasadas":completed-on_time,
                "sla_pct":round(100*on_time/completed,2) if completed else None,
                "criterio_sla":"dias corridos; somente concluidas no denominador"}


def automation_reference(path, identifier, clock=time.time):
    """Read a local simulated Automation Center status, without opening a writable DB."""
    with closing(sqlite3.connect(Path(path).resolve().as_uri()+"?mode=ro",uri=True,timeout=5)) as db:
        row = db.execute("SELECT status,expires FROM workflows WHERE id=?",(identifier,)).fetchone()
    if not row:
        raise AdminMissing("Automation reference not found")
    state,expires = row
    if state not in {"pending","approved","rejected","cancelled","expired"}:
        raise sqlite3.DatabaseError("Unexpected workflow state")
    if state == "pending" and expires <= clock():
        state = "expired"
    return {"id":identifier,"status":state,"vinculo_persistido":False,"somente_consulta":True}
