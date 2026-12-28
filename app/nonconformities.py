"""IND07: synthetic SGQ/CAPA records, independent from operational execution."""
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.continuous_improvement import PDCA, EightD, Ishikawa, FiveWhys, resumo_investigacao
from app.quality_methods import Plano5W2H

APP_ID = 0x51525045
MAX_RECORDS = 300
MAX_CYCLES = 5
MAX_ACTIONS = 20
Status = Literal["aberta", "plano_acao", "em_execucao", "verificacao", "encerrada", "ineficaz", "cancelada"]
Method = Literal["5_porques", "ishikawa", "8d", "pdca"]
Cause = Literal["maquina", "metodo", "material", "mao_de_obra", "medicao", "meio_ambiente"]
Count = Annotated[int, Field(ge=0, le=1_000_000)]
Sample = Annotated[int, Field(ge=1, le=1_000_000)]
Cycle = Annotated[int, Field(ge=1, le=MAX_CYCLES)]
EventID = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)]
ActionKind = Literal["corretiva", "preventiva"]
ACTIVE = {"aberta", "plano_acao", "em_execucao", "verificacao"}


class NCConflict(ValueError):
    pass


class NCMissing(ValueError):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class NCRegister(Strict):
    codigo: Code
    setor: Code
    processo: Code
    origem: Literal["producao", "manutencao", "auditoria", "documental", "administrativo", "fornecedor"]
    severidade: Literal["baixa", "media", "alta", "critica"]
    ocorrencia_demo: Code
    reportante_demo: Code
    data_deteccao: DateText
    prazo: DateText
    amostra_inicial: Sample
    nao_conformes_inicial: Annotated[int, Field(ge=1, le=1_000_000)]
    meta_ppm: Annotated[int, Field(ge=0, le=999_999)]

    @field_validator("data_deteccao", "prazo")
    @classmethod
    def dates(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def validate_scope(self):
        if self.prazo < self.data_deteccao or self.nao_conformes_inicial > self.amostra_inicial:
            raise ValueError("Invalid baseline or due date")
        if self.meta_ppm * self.amostra_inicial >= self.nao_conformes_inicial * 1_000_000:
            raise ValueError("Target must improve baseline defect rate")
        return self


class Confirmed(Strict):
    operacao_id: EventID
    codigo: Code
    ciclo: Cycle
    responsavel_demo: Code
    confirma_simulacao: bool

    @field_validator("confirma_simulacao")
    @classmethod
    def confirmation(cls, value):
        if not value:
            raise ValueError("Explicit simulation confirmation required")
        return value


class Investigation(Confirmed):
    metodo: Method
    categoria_causa: Cause
    causa_demo: Code
    evidencia_demo: Code
    referencias_demo: list[Code] = Field(min_length=1, max_length=6)
    data_investigacao: DateText

    @field_validator("data_investigacao")
    @classmethod
    def date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def validate_method(self):
        if len(set(self.referencias_demo)) != len(self.referencias_demo):
            raise ValueError("Duplicate investigation references")
        if self.metodo == "5_porques" and len(self.referencias_demo) != 5:
            raise ValueError("Five distinct why references required")
        return self


class ActionCreate(Confirmed):
    acao_codigo: Code
    tipo: ActionKind
    o_que_demo: Code
    por_que_demo: Code
    onde_demo: Code
    como_demo: Code
    quem_demo: Code
    prazo: DateText
    custo_estimado_centavos: Annotated[int, Field(ge=0, le=100_000_000)]

    @field_validator("prazo")
    @classmethod
    def date(cls, value):
        return checked_date(value)


class ActionComplete(Confirmed):
    acao_codigo: Code
    evidencia_demo: Code
    data_conclusao: DateText

    @field_validator("data_conclusao")
    @classmethod
    def date(cls, value):
        return checked_date(value)


class NCTransition(Confirmed):
    estado_esperado: Status
    acao: Literal["aprovar_plano", "enviar_verificacao", "verificar", "cancelar"]
    evidencia_demo: Code
    data_decisao: DateText
    amostra: Sample | None = None
    nao_conformes: Count | None = None

    @field_validator("data_decisao")
    @classmethod
    def date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def verify_measurement(self):
        if self.acao == "verificar":
            if self.amostra is None or self.nao_conformes is None or self.nao_conformes > self.amostra:
                raise ValueError("Valid measurement required")
        elif self.amostra is not None or self.nao_conformes is not None:
            raise ValueError("Measurement only for effectiveness verification")
        return self


def canonical(data):
    return json.dumps(data.model_dump(), sort_keys=True, separators=(",", ":"))


def record_row(row):
    item = dict(row)
    item.pop("request", None)
    return item


def event_row(row):
    item = dict(row)
    item["dados"] = json.loads(item.pop("payload"))
    return item


class NCStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            app_id = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            if app_id == APP_ID and version == 1:
                tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"nc_records", "nc_investigations", "nc_actions", "nc_events"} <= tables:
                    raise sqlite3.DatabaseError("Invalid NC schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new NC database")
            db.execute("""CREATE TABLE nc_records(
                codigo TEXT PRIMARY KEY,request TEXT NOT NULL,setor TEXT NOT NULL,processo TEXT NOT NULL,
                origem TEXT NOT NULL,severidade TEXT NOT NULL,ocorrencia_demo TEXT NOT NULL,
                reportante_demo TEXT NOT NULL,data_deteccao TEXT NOT NULL,prazo TEXT NOT NULL,
                amostra_inicial INTEGER NOT NULL CHECK(amostra_inicial BETWEEN 1 AND 1000000),
                nao_conformes_inicial INTEGER NOT NULL CHECK(nao_conformes_inicial BETWEEN 1 AND amostra_inicial),
                meta_ppm INTEGER NOT NULL CHECK(meta_ppm BETWEEN 0 AND 999999),
                ciclo INTEGER NOT NULL CHECK(ciclo BETWEEN 1 AND 5),
                status TEXT NOT NULL CHECK(status IN ('aberta','plano_acao','em_execucao','verificacao','encerrada','ineficaz','cancelada')),
                ultima_data TEXT NOT NULL,criado_em TEXT NOT NULL,atualizado_em TEXT NOT NULL)""")
            db.execute("""CREATE TABLE nc_investigations(
                codigo TEXT NOT NULL REFERENCES nc_records(codigo),ciclo INTEGER NOT NULL,
                payload TEXT NOT NULL,PRIMARY KEY(codigo,ciclo))""")
            db.execute("""CREATE TABLE nc_actions(
                codigo TEXT NOT NULL REFERENCES nc_records(codigo),ciclo INTEGER NOT NULL,
                acao_codigo TEXT NOT NULL,payload TEXT NOT NULL,conclusao TEXT,
                PRIMARY KEY(codigo,ciclo,acao_codigo))""")
            db.execute("""CREATE TABLE nc_events(
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE,codigo TEXT NOT NULL REFERENCES nc_records(codigo),
                ciclo INTEGER NOT NULL,tipo TEXT NOT NULL,payload TEXT NOT NULL,
                estado_novo TEXT NOT NULL,ciclo_novo INTEGER NOT NULL,
                eficaz INTEGER CHECK(eficaz IN (0,1)),registrado_em TEXT NOT NULL)""")
            db.execute("CREATE INDEX nc_history ON nc_events(codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.row_factory = sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    def register(self, data):
        with self.transaction() as db:
            old = db.execute("SELECT * FROM nc_records WHERE codigo=?", (data.codigo,)).fetchone()
            if old:
                if old["request"] != canonical(data):
                    raise NCConflict("NC code reused differently")
                return record_row(old)
            if db.execute("SELECT count(*) FROM nc_records").fetchone()[0] >= MAX_RECORDS:
                raise NCConflict("Demonstration record limit")
            stamp = now()
            db.execute("""INSERT INTO nc_records VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,1,'aberta',?,?,?)""",
                (data.codigo,canonical(data),data.setor,data.processo,data.origem,data.severidade,
                 data.ocorrencia_demo,data.reportante_demo,data.data_deteccao,data.prazo,
                 data.amostra_inicial,data.nao_conformes_inicial,data.meta_ppm,data.data_deteccao,stamp,stamp))
            return record_row(self._record(db,data.codigo))

    @staticmethod
    def _record(db, codigo):
        row = db.execute("SELECT * FROM nc_records WHERE codigo=?", (codigo,)).fetchone()
        if not row:
            raise NCMissing("NC not registered")
        return row

    @staticmethod
    def _replay(db, data, kind):
        old = db.execute("SELECT * FROM nc_events WHERE operacao_id=?", (data.operacao_id,)).fetchone()
        if old:
            if old["tipo"] != kind or old["payload"] != canonical(data):
                raise NCConflict("Operation ID reused differently")
            return event_row(old)
        return None

    @staticmethod
    def _check_cycle(row, data, state):
        if row["ciclo"] != data.ciclo or row["status"] != state:
            raise NCConflict("State or cycle changed")

    @staticmethod
    def _date(row, date):
        if date < row["ultima_data"]:
            raise NCConflict("Event dates must be nondecreasing")

    @staticmethod
    def _event(db, data, kind, target, cycle, date, effective=None):
        stamp = now()
        db.execute("UPDATE nc_records SET status=?,ciclo=?,ultima_data=?,atualizado_em=? WHERE codigo=?",
                   (target,cycle,date,stamp,data.codigo))
        db.execute("""INSERT INTO nc_events(operacao_id,codigo,ciclo,tipo,payload,estado_novo,ciclo_novo,eficaz,registrado_em)
            VALUES(?,?,?,?,?,?,?,?,?)""",
            (data.operacao_id,data.codigo,data.ciclo,kind,canonical(data),target,cycle,effective,stamp))
        return event_row(db.execute("SELECT * FROM nc_events WHERE operacao_id=?", (data.operacao_id,)).fetchone())

    @staticmethod
    def _investigation(db, codigo, ciclo):
        row = db.execute("SELECT payload FROM nc_investigations WHERE codigo=? AND ciclo=?", (codigo,ciclo)).fetchone()
        return json.loads(row[0]) if row else None

    @staticmethod
    def _actions(db, codigo, ciclo):
        return [{"plano":json.loads(r["payload"]), "conclusao":json.loads(r["conclusao"]) if r["conclusao"] else None}
                for r in db.execute("SELECT * FROM nc_actions WHERE codigo=? AND ciclo=? ORDER BY acao_codigo",(codigo,ciclo))]

    def investigate(self, data):
        with self.transaction() as db:
            retry = self._replay(db,data,"investigar")
            if retry:
                return retry
            row = self._record(db,data.codigo)
            self._check_cycle(row,data,"aberta")
            self._date(row,data.data_investigacao)
            if data.responsavel_demo == row["reportante_demo"]:
                raise NCConflict("Investigator must differ from reporter")
            db.execute("INSERT INTO nc_investigations VALUES(?,?,?)",(data.codigo,data.ciclo,canonical(data)))
            return self._event(db,data,"investigar","plano_acao",data.ciclo,data.data_investigacao)

    def create_action(self, data):
        with self.transaction() as db:
            retry = self._replay(db,data,"planejar_acao")
            if retry:
                return retry
            row = self._record(db,data.codigo)
            self._check_cycle(row,data,"plano_acao")
            if data.prazo < row["ultima_data"]:
                raise NCConflict("Action due date before current NC date")
            if len(self._actions(db,data.codigo,data.ciclo)) >= MAX_ACTIONS:
                raise NCConflict("Action limit")
            if db.execute("SELECT 1 FROM nc_actions WHERE codigo=? AND ciclo=? AND acao_codigo=?",
                          (data.codigo,data.ciclo,data.acao_codigo)).fetchone():
                raise NCConflict("Action code already registered")
            db.execute("INSERT INTO nc_actions VALUES(?,?,?,?,NULL)",(data.codigo,data.ciclo,data.acao_codigo,canonical(data)))
            return self._event(db,data,"planejar_acao","plano_acao",data.ciclo,row["ultima_data"])

    def complete_action(self, data):
        with self.transaction() as db:
            retry = self._replay(db,data,"concluir_acao")
            if retry:
                return retry
            row = self._record(db,data.codigo)
            self._check_cycle(row,data,"em_execucao")
            self._date(row,data.data_conclusao)
            action = db.execute("SELECT * FROM nc_actions WHERE codigo=? AND ciclo=? AND acao_codigo=?",
                                (data.codigo,data.ciclo,data.acao_codigo)).fetchone()
            if not action:
                raise NCMissing("Action not registered")
            if action["conclusao"] or json.loads(action["payload"])["quem_demo"] != data.responsavel_demo:
                raise NCConflict("Action already completed or wrong declared owner")
            db.execute("UPDATE nc_actions SET conclusao=? WHERE codigo=? AND ciclo=? AND acao_codigo=?",
                       (canonical(data),data.codigo,data.ciclo,data.acao_codigo))
            return self._event(db,data,"concluir_acao","em_execucao",data.ciclo,data.data_conclusao)

    def transition(self, data):
        with self.transaction() as db:
            retry = self._replay(db,data,data.acao)
            if retry:
                return retry
            row = self._record(db,data.codigo)
            self._check_cycle(row,data,data.estado_esperado)
            self._date(row,data.data_decisao)
            actions = self._actions(db,data.codigo,data.ciclo)
            investigation = self._investigation(db,data.codigo,data.ciclo)
            actors = {row["reportante_demo"]}
            actors.update(a["plano"]["quem_demo"] for a in actions)
            actors.update(a["plano"]["responsavel_demo"] for a in actions)
            if investigation:
                actors.add(investigation["responsavel_demo"])
            cycle, effective = data.ciclo, None
            if data.acao == "aprovar_plano" and row["status"] == "plano_acao":
                if {a["plano"]["tipo"] for a in actions} != {"corretiva","preventiva"} or data.responsavel_demo in actors:
                    raise NCConflict("Both action types and independent declared reviewer required")
                target = "em_execucao"
            elif data.acao == "enviar_verificacao" and row["status"] == "em_execucao":
                if not actions or not all(a["conclusao"] for a in actions):
                    raise NCConflict("Complete all actions before verification")
                target = "verificacao"
            elif data.acao == "verificar" and row["status"] == "verificacao":
                approval = db.execute("""SELECT payload FROM nc_events WHERE codigo=? AND ciclo=? AND tipo='aprovar_plano'""",
                                      (data.codigo,data.ciclo)).fetchone()
                if approval:
                    actors.add(json.loads(approval[0])["responsavel_demo"])
                if data.responsavel_demo in actors:
                    raise NCConflict("Independent declared verifier required")
                if data.amostra < row["amostra_inicial"]:
                    raise NCConflict("Verification sample smaller than baseline")
                # Exact integer comparison prevents rounding-induced false approval.
                effective = data.nao_conformes * 1_000_000 <= row["meta_ppm"] * data.amostra
                if effective:
                    target = "encerrada"
                elif cycle < MAX_CYCLES:
                    cycle += 1
                    target = "aberta"
                else:
                    target = "ineficaz"
            elif data.acao == "cancelar" and row["status"] in ACTIVE:
                target = "cancelada"
            else:
                raise NCConflict("Transition not allowed")
            return self._event(db,data,data.acao,target,cycle,data.data_decisao,effective)

    def list_records(self, status=None):
        with self.connection() as db:
            rows = db.execute("SELECT * FROM nc_records ORDER BY codigo") if status is None else db.execute(
                "SELECT * FROM nc_records WHERE status=? ORDER BY codigo",(status,))
            return [record_row(r) for r in rows]

    def details(self, codigo, ciclo=None):
        with self.connection() as db:
            # One read transaction for a consistent view of record, investigation and actions.
            db.execute("BEGIN")
            row = self._record(db,codigo)
            cycle = row["ciclo"] if ciclo is None else ciclo
            if cycle > row["ciclo"]:
                raise NCMissing("Cycle not registered")
            return {"registro":record_row(row),"ciclo_consultado":cycle,
                    "investigacao":self._investigation(db,codigo,cycle),
                    "acoes":self._actions(db,codigo,cycle)}

    def history(self, codigo=None, before=None, limit=100):
        if type(limit) is not int or not 1 <= limit <= 100:
            raise ValueError("Invalid limit")
        clauses,args = [],[]
        if codigo is not None:
            clauses.append("codigo=?")
            args.append(codigo)
        if before is not None:
            clauses.append("sequencia<?")
            args.append(before)
        where = " WHERE " + " AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows = [event_row(r) for r in db.execute(
                "SELECT * FROM nc_events"+where+" ORDER BY sequencia DESC LIMIT ?",(*args,limit+1))]
            return {"eventos":rows[:limit],"proxima_pagina":rows[limit-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self, reference):
        with self.connection() as db:
            db.execute("BEGIN")
            records = [record_row(r) for r in db.execute("SELECT * FROM nc_records")]
            checks = db.execute("SELECT eficaz,count(*) FROM nc_events WHERE tipo='verificar' GROUP BY eficaz").fetchall()
        counts = {s:sum(r["status"]==s for r in records) for s in ("aberta","plano_acao","em_execucao","verificacao","encerrada","ineficaz","cancelada")}
        outcomes = {r[0]:r[1] for r in checks}
        return {"data_referencia":reference,"total":len(records),"por_status":counts,
                "ativas_atrasadas":sum(r["status"] in ACTIVE and r["prazo"]<reference for r in records),
                "verificacoes_eficazes":outcomes.get(1,0),"verificacoes_ineficazes":outcomes.get(0,0)}


def method_view(details):
    """Reuse existing quality record models as a reference-only structured dossier."""
    record, inv, actions = details["registro"], details["investigacao"], details["acoes"]
    plans = []
    for a in actions:
        p = a["plano"]
        plan = Plano5W2H(o_que=p["o_que_demo"],por_que=p["por_que_demo"],onde=p["onde_demo"],
                        quando=p["prazo"],quem=p["quem_demo"],como=p["como_demo"],
                        quanto=str(p["custo_estimado_centavos"])+" centavos BRL (simulado)")
        plans.append({"acao_codigo":p["acao_codigo"],"plano":plan.model_dump()})
    investigation = None
    if inv:
        refs = inv["referencias_demo"]
        problem = record["ocorrencia_demo"]
        if inv["metodo"] == "5_porques":
            model = FiveWhys(problema=problem,respostas=refs,evidencia=inv["evidencia_demo"])
        elif inv["metodo"] == "ishikawa":
            model = Ishikawa(problema=problem,**{inv["categoria_causa"]:refs})
        elif inv["metodo"] == "8d":
            model = EightD(d1_equipe=inv["responsavel_demo"],d2_problema=problem,d4_causa_raiz=inv["causa_demo"])
        else:
            model = PDCA(planejar=problem+" / "+inv["causa_demo"])
        investigation = resumo_investigacao(model)
    return {"investigacao_metodo":investigation,"planos_5w2h":plans,
            "evidencia_verificada_externamente":False,"causa_confirmada_automaticamente":False,
            "metodos_completos_automaticamente":False}
