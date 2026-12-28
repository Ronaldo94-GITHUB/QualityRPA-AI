"""IND20: role-based synthetic competency matrices and learning plans."""
import json
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from datetime import date
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator

from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Strict, Simulation, OperationID
from app.risk_management import context as risk_context

APP_ID = 0x51525051
LIMITS = {"skill_roles": 100, "skill_assessments": 400, "skill_plans": 500}
TABLES = set(LIMITS) | {"skill_events"}
Kind = Literal["avaliacao", "plano"]
State = Literal["rascunho", "planejado", "em_revisao", "revisado", "rejeitado", "cancelado"]
Level = Annotated[int, Field(ge=0, le=4)]
RequiredLevel = Annotated[int, Field(ge=1, le=4)]
Minutes = Annotated[int, Field(ge=1, le=100000)]
ContextKind = Literal["producao", "manutencao", "qualidade"]
KINDS = {"avaliacao": "skill_assessments", "plano": "skill_plans"}


class SkillConflict(ValueError):
    pass


class SkillMissing(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class Requirement(Strict):
    competencia: Code
    nivel_requerido: RequiredLevel
    exige_validade: bool


class Role(Simulation):
    codigo: Code
    area: Literal["producao", "manutencao", "qualidade", "administrativo", "logistica", "engenharia"]
    requisitos: Annotated[list[Requirement], Field(min_length=1, max_length=12)]

    @field_validator("requisitos")
    @classmethod
    def unique(cls, values):
        if len({v.competencia for v in values}) != len(values):
            raise ValueError("Duplicate competency")
        return sorted(values, key=lambda v: v.competencia)


class Observation(Strict):
    competencia: Code
    nivel_declarado: Level | None
    evidencia_demo: Code | None = None
    validade_ate: DateText | None = None

    @field_validator("validade_ate")
    @classmethod
    def valid_date(cls, v):
        return checked_date(v) if v is not None else None

    @model_validator(mode="after")
    def evidence(self):
        if self.nivel_declarado is None:
            if self.evidencia_demo is not None or self.validade_ate is not None:
                raise ValueError("Unknown level cannot have declared evidence or expiration")
        elif self.evidencia_demo is None:
            raise ValueError("Declared evidence required")
        return self


class Dated(Simulation):
    codigo: Code
    responsavel_demo: Code
    data_referencia: DateText
    prazo: DateText

    @field_validator("data_referencia", "prazo")
    @classmethod
    def dates(cls, v):
        return checked_date(v)

    @model_validator(mode="after")
    def date_order(self):
        if self.prazo < self.data_referencia:
            raise ValueError("Deadline precedes reference")
        return self


class Assessment(Dated):
    funcao: Code
    perfil_demo: Code
    observacoes: Annotated[list[Observation], Field(min_length=1, max_length=12)]

    @field_validator("observacoes")
    @classmethod
    def unique(cls, values):
        if len({v.competencia for v in values}) != len(values):
            raise ValueError("Duplicate observation")
        return sorted(values, key=lambda v: v.competencia)


class Plan(Dated):
    avaliacao: Code
    competencia: Code
    treinamento_demo: Code
    modalidade: Literal["curso", "pratica_simulada", "mentoria", "estudo"]
    minutos_planejados: Minutes


class Event(Simulation):
    tipo: Kind
    codigo: Code
    operacao_id: OperationID
    estado_esperado: State
    acao: Literal["submeter", "aprovar", "rejeitar", "cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText
    minutos_declarados: Minutes | None = None

    @field_validator("data_evento")
    @classmethod
    def valid_date(cls, v):
        return checked_date(v)

    @model_validator(mode="after")
    def exact_payload(self):
        if (self.minutos_declarados is not None) != (self.tipo == "plano" and self.acao == "submeter"):
            raise ValueError("Declared learning duration required only when submitting a plan")
        return self


def coverage(assessment, reference):
    """An explicit scenario snapshot; no individual or operational eligibility decision."""
    checked_date(reference)
    if reference < assessment["data_referencia"]:
        raise SkillConflict("Reference precedes assessment")
    rows = []
    for item in assessment["matriz"]:
        level, required, expiry = item["nivel_declarado"], item["nivel_requerido"], item["validade_ate"]
        days = (date.fromisoformat(expiry)-date.fromisoformat(reference)).days if expiry else None
        # Expiration and missing proficiency are independent signals.
        expired = days is not None and days < 0
        gap = max(0, required-level) if level is not None else None
        status = "sem_avaliacao" if level is None else "vencida" if expired else "lacuna" if gap else "atende_declarado"
        rows.append({**item, "lacuna_niveis": gap, "situacao": status,
                     "validade_vencida": expired, "vence_em_30_dias": days is not None and 0 <= days <= 30,
                     "dias_ate_validade": days})
    return rows


def records(db, table):
    result = [json.loads(raw) for raw, in db.execute(f"SELECT registro FROM {table} ORDER BY codigo LIMIT ?", (LIMITS[table]+1,))]
    if len(result) > LIMITS[table]:
        raise ValueError("Skill ledger limit")
    return result


def skill_metrics(db, reference):
    assessments, plans = records(db, "skill_assessments"), records(db, "skill_plans")
    # Latest approved snapshot per declared role/profile, not a ranking of people.
    selected = {}
    for r in assessments:
        if r["status"] == "revisado" and r["data_ultimo_evento"] <= reference:
            key = (r["funcao"], r["perfil_demo"])
            if key not in selected or selected[key]["data_referencia"] < r["data_referencia"]:
                selected[key] = r
    statuses = Counter()
    expired = upcoming = gaps = 0
    for r in selected.values():
        for item in coverage(r, reference):
            statuses[item["situacao"]] += 1
            expired += item["validade_vencida"]
            upcoming += item["vence_em_30_dias"]
            gaps += bool(item["lacuna_niveis"])
    total = sum(statuses.values())
    p = Counter(r["status"] for r in plans)
    a = Counter(r["status"] for r in assessments)
    return {"competencias_funcoes": len(records(db, "skill_roles")),
            "competencias_avaliacoes": len(assessments), "competencias_avaliacoes_revisadas": a["revisado"],
            "competencias_perfis_funcao_avaliados": len(selected),
            "competencias_requisitos": total, "competencias_atendem_declarado": statuses["atende_declarado"],
            "competencias_sem_avaliacao": statuses["sem_avaliacao"], "competencias_lacunas": gaps,
            "competencias_validade_vencida": expired, "competencias_vencem_30_dias": upcoming,
            "competencias_cobertura_pct": round(statuses["atende_declarado"]*100/total,2) if total else None,
            "competencias_revisoes_atrasadas": sum(r["status"] in {"rascunho", "em_revisao"} and r["prazo"] < reference for r in assessments),
            "competencias_planos": len(plans), "competencias_planos_revisados": p["revisado"],
            "competencias_planos_pendentes": p["planejado"]+p["em_revisao"],
            "competencias_planos_atrasados": sum(r["status"] in {"planejado", "em_revisao"} and r["prazo"] < reference for r in plans),
            "competencias_minutos_treinamento_revisados": sum(r["minutos_declarados"] for r in plans if r["status"] == "revisado" and r["data_ultimo_evento"] <= reference)}


class SkillStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            identity = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity == APP_ID and version == 1:
                if not TABLES <= tables:
                    raise sqlite3.DatabaseError("Invalid skill schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not an empty skill ledger")
            db.execute("CREATE TABLE skill_roles(codigo TEXT PRIMARY KEY, original TEXT NOT NULL, registro TEXT NOT NULL)")
            db.execute("""CREATE TABLE skill_assessments(codigo TEXT PRIMARY KEY, funcao TEXT NOT NULL REFERENCES skill_roles(codigo),
                perfil TEXT NOT NULL, data_referencia TEXT NOT NULL, original TEXT NOT NULL, registro TEXT NOT NULL,
                UNIQUE(funcao,perfil,data_referencia))""")
            db.execute("""CREATE TABLE skill_plans(codigo TEXT PRIMARY KEY, avaliacao TEXT NOT NULL REFERENCES skill_assessments(codigo),
                competencia TEXT NOT NULL, original TEXT NOT NULL, registro TEXT NOT NULL, UNIQUE(avaliacao,competencia))""")
            db.execute("""CREATE TABLE skill_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT, operacao_id TEXT UNIQUE NOT NULL,
                tipo TEXT NOT NULL, codigo TEXT NOT NULL, payload TEXT NOT NULL, resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX skill_history ON skill_events(tipo,codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path, timeout=5)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db, db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def get(db, table, code):
        row = db.execute(f"SELECT registro FROM {table} WHERE codigo=?", (code,)).fetchone()
        if not row:
            raise SkillMissing("Record not registered")
        return json.loads(row[0])

    def create(self, d):
        table = "skill_roles" if isinstance(d, Role) else "skill_assessments" if isinstance(d, Assessment) else "skill_plans"
        original = canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior = db.execute(f"SELECT original,registro FROM {table} WHERE codigo=?", (d.codigo,)).fetchone()
            if prior:
                if prior[0] != original:
                    raise SkillConflict("Immutable record")
                return json.loads(prior[1])
            if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0] >= LIMITS[table]:
                raise SkillConflict("Record limit")
            r = {**d.model_dump(mode="json"), "criado_em": now()}
            cols = (d.codigo,)
            if isinstance(d, Assessment):
                role = self.get(db, "skill_roles", d.funcao)
                requirements = {v["competencia"]:v for v in role["requisitos"]}
                observations = {v.competencia:v.model_dump(mode="json") for v in d.observacoes}
                if set(requirements) != set(observations):
                    raise SkillConflict("Observations must match every role requirement")
                for k, obs in observations.items():
                    if obs["nivel_declarado"] is not None:
                        if requirements[k]["exige_validade"] and obs["validade_ate"] is None:
                            raise SkillConflict("Declared validity date required")
                        if not requirements[k]["exige_validade"] and obs["validade_ate"] is not None:
                            raise SkillConflict("Unexpected validity date")
                if db.execute("SELECT 1 FROM skill_assessments WHERE funcao=? AND perfil=? AND data_referencia=?",
                              (d.funcao,d.perfil_demo,d.data_referencia)).fetchone():
                    raise SkillConflict("Assessment date already registered")
                r.update(matriz=[{**requirements[k],**observations[k]} for k in sorted(requirements)],
                         status="rascunho", data_ultimo_evento=d.data_referencia, revisor_demo=None)
                cols += (d.funcao,d.perfil_demo,d.data_referencia)
            elif isinstance(d, Plan):
                assessment = self.get(db, "skill_assessments", d.avaliacao)
                if assessment["status"] != "revisado" or d.data_referencia < assessment["data_ultimo_evento"]:
                    raise SkillConflict("Plan requires reviewed assessment and compatible date")
                row = next((x for x in coverage(assessment,d.data_referencia) if x["competencia"] == d.competencia),None)
                if row is None:
                    raise SkillConflict("Competency not in assessment")
                if db.execute("SELECT 1 FROM skill_plans WHERE avaliacao=? AND competencia=?",(d.avaliacao,d.competencia)).fetchone():
                    raise SkillConflict("Plan already registered for assessment competency")
                r.update(status="planejado", data_ultimo_evento=d.data_referencia, revisor_demo=None,
                         minutos_declarados=None, situacao_origem=row["situacao"])
                cols += (d.avaliacao,d.competencia)
            saved = canonical(r)
            values = (*cols,original,saved)
            db.execute(f"INSERT INTO {table} VALUES({','.join('?' for _ in values)})",values)
            return json.loads(saved)

    def event(self, d):
        payload = canonical(d.model_dump(mode="json"))
        table = KINDS[d.tipo]
        with self.transaction() as db:
            prior = db.execute("SELECT payload,resultado FROM skill_events WHERE operacao_id=?",(d.operacao_id,)).fetchone()
            if prior:
                if prior[0] != payload:
                    raise SkillConflict("Operation ID conflict")
                return json.loads(prior[1])
            r = self.get(db,table,d.codigo)
            state,owner = r["status"],d.ator_demo == r["responsavel_demo"]
            if state != d.estado_esperado or d.data_evento < r["data_ultimo_evento"]:
                raise SkillConflict("State or date conflict")
            if state in {"rascunho","planejado"} and owner and d.acao in {"submeter","cancelar"}:
                r["status"] = "em_revisao" if d.acao == "submeter" else "cancelado"
                if d.tipo == "plano" and d.acao == "submeter":
                    r["minutos_declarados"] = d.minutos_declarados
            elif state == "em_revisao" and not owner and d.acao in {"aprovar","rejeitar"}:
                r["status"] = "revisado" if d.acao == "aprovar" else "rejeitado"
                r["revisor_demo"] = d.ator_demo
            else:
                raise SkillConflict("Action or declared actor conflict")
            r["data_ultimo_evento"] = d.data_evento
            db.execute(f"UPDATE {table} SET registro=? WHERE codigo=?",(canonical(r),d.codigo))
            e = {**d.model_dump(mode="json"),"estado_novo":r["status"],"registrado_em":now()}
            cur = db.execute("INSERT INTO skill_events(operacao_id,tipo,codigo,payload,resultado) VALUES(?,?,?,?,?)",
                             (d.operacao_id,d.tipo,d.codigo,payload,canonical(e)))
            e["sequencia"] = cur.lastrowid
            saved = canonical(e)
            db.execute("UPDATE skill_events SET resultado=? WHERE sequencia=?",(saved,cur.lastrowid))
            return json.loads(saved)

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return {key:records(db,table) for key,table in zip(("funcoes","avaliacoes","planos"),LIMITS)}

    def detail(self,kind,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"registro":self.get(db,KINDS[kind],code),"eventos":[json.loads(raw) for raw, in
                db.execute("SELECT resultado FROM skill_events WHERE tipo=? AND codigo=? ORDER BY sequencia",(kind,code))]}

    def matrix(self,code,reference):
        with self.connection() as db:
            db.execute("BEGIN")
            r = self.get(db,"skill_assessments",code)
            return {"matriz":coverage(r,reference),"revisado_na_referencia":r["status"]=="revisado" and r["data_ultimo_evento"]<=reference,
                    "avaliacao":code,"funcao":r["funcao"],"data_referencia":reference}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return skill_metrics(db,reference)


def context(kind,code,environ=None):
    r = risk_context(kind,code,environ)
    return {"referencia":r["referencia"],"tipo":kind,"codigo_demo":code,"somente_leitura":True,
            "vinculo_verificado":False,"competencias_inferidas":False}
