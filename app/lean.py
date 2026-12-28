"""IND14: bounded synthetic Lean studies and independent-review simulations."""
import json
import math
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal, Union

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Simulation, Strict, OperationID

APP_ID = 0x5152504B
MAX_STUDIES = 300
Waste = Literal["defeitos","superproducao","espera","talento_nao_utilizado","transporte","estoque","movimento","processamento_excessivo"]
WASTES = ("defeitos","superproducao","espera","talento_nao_utilizado","transporte","estoque","movimento","processamento_excessivo")
State = Literal["rascunho","em_revisao","concluido","rejeitado","cancelado"]
ACTIVE = {"rascunho","em_revisao"}
Amount = Annotated[int,Field(ge=0,le=1_000_000)]
Positive = Annotated[int,Field(ge=1,le=1_000_000)]
Seconds = Annotated[int,Field(ge=1,le=86400)]


class LeanConflict(ValueError):
    pass


class LeanMissing(ValueError):
    pass


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True)


class StudyBase(Simulation):
    codigo: Code
    processo: Code
    responsavel_demo: Code
    prazo: DateText

    @field_validator("prazo")
    @classmethod
    def date(cls,v):
        return checked_date(v)


class Kaizen(StudyBase):
    tipo: Literal["kaizen"]
    desperdicio: Waste
    unidade: Literal["segundos","centimetros","unidades","ocorrencias"]
    linha_base: Amount
    meta: Amount
    direcao: Literal["reduzir","aumentar"]

    @model_validator(mode="after")
    def improvement(self):
        if (self.direcao=="reduzir" and self.meta>=self.linha_base) or (self.direcao=="aumentar" and self.meta<=self.linha_base):
            raise ValueError("Target must represent improvement")
        return self


class Point(Strict):
    x_cm: Amount
    y_cm: Amount


class Spaghetti(StudyBase):
    tipo: Literal["spaghetti"]
    atual: Annotated[list[Point],Field(min_length=2,max_length=30)]
    proposta: Annotated[list[Point],Field(min_length=2,max_length=30)]

    @model_validator(mode="after")
    def comparable(self):
        if self.atual[0]!=self.proposta[0] or self.atual[-1]!=self.proposta[-1]:
            raise ValueError("Routes must share endpoints")
        if self.atual[0]==self.atual[-1] or any(a==b for route in (self.atual,self.proposta) for a,b in zip(route,route[1:])):
            raise ValueError("Distinct endpoints and consecutive points required")
        return self


class SetupStep(Strict):
    codigo: Code
    atual_seg: Seconds
    proposta_seg: Seconds
    categoria_atual: Literal["interno","externo"]
    categoria_proposta: Literal["interno","externo"]


class SMED(StudyBase):
    tipo: Literal["smed"]
    etapas: Annotated[list[SetupStep],Field(min_length=1,max_length=20)]

    @model_validator(mode="after")
    def unique(self):
        if len({s.codigo for s in self.etapas})!=len(self.etapas):
            raise ValueError("Duplicate setup step")
        return self


class Kanban(StudyBase):
    tipo: Literal["kanban"]
    demanda_un_h: Positive
    reposicao_min: Annotated[int,Field(ge=1,le=10080)]
    seguranca_pct: Annotated[int,Field(ge=0,le=100)]
    capacidade_contentor: Positive


class StandardStep(Strict):
    codigo: Code
    duracao_seg: Seconds
    controle_demo: Code


class Standard(StudyBase):
    tipo: Literal["trabalho_padronizado"]
    revisao: Annotated[int,Field(ge=1,le=100)]
    etapas: Annotated[list[StandardStep],Field(min_length=1,max_length=20)]
    takt_seg: Seconds

    @model_validator(mode="after")
    def unique(self):
        if len({s.codigo for s in self.etapas})!=len(self.etapas):
            raise ValueError("Duplicate standard step")
        return self


Study = Annotated[Union[Kaizen,Spaghetti,SMED,Kanban,Standard],Field(discriminator="tipo")]


class Event(Simulation):
    operacao_id: OperationID
    codigo: Code
    estado_esperado: State
    acao: Literal["submeter","aprovar","rejeitar","cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    resultado_declarado: Amount | None = None


def reduction(old,new):
    return round(100*(old-new)/old,2) if old else None


def distance(points):
    return sum(math.hypot(b.x_cm-a.x_cm,b.y_cm-a.y_cm) for a,b in zip(points,points[1:]))


def analyze(data):
    if isinstance(data,Kaizen):
        return {"variacao_meta_pct":round(100*(data.meta-data.linha_base)/data.linha_base,2) if data.linha_base else None}
    if isinstance(data,Spaghetti):
        old,new=distance(data.atual),distance(data.proposta)
        return {"distancia_atual_m":round(old/100,3),"distancia_proposta_m":round(new/100,3),
                "reducao_distancia_pct":reduction(old,new)}
    if isinstance(data,SMED):
        old=sum(s.atual_seg for s in data.etapas)
        new=sum(s.proposta_seg for s in data.etapas)
        internal=sum(s.atual_seg for s in data.etapas if s.categoria_atual=="interno")
        proposed=sum(s.proposta_seg for s in data.etapas if s.categoria_proposta=="interno")
        return {"total_atual_seg":old,"total_proposto_seg":new,"interno_atual_seg":internal,"interno_proposto_seg":proposed,
                "externo_atual_seg":old-internal,"externo_proposto_seg":new-proposed,
                "reducao_interno_pct":reduction(internal,proposed),"reducao_total_pct":reduction(old,new)}
    if isinstance(data,Kanban):
        # Demand per hour; replenishment in minutes. Exact integer ceiling.
        numerator=data.demanda_un_h*data.reposicao_min*(100+data.seguranca_pct)
        denominator=60*100*data.capacidade_contentor
        cards=(numerator+denominator-1)//denominator
        return {"cartoes_teoricos":cards,"unidades_teoricas":cards*data.capacidade_contentor}
    if isinstance(data,Standard):
        cycle=sum(s.duracao_seg for s in data.etapas)
        return {"ciclo_teorico_seg":cycle,"takt_seg":data.takt_seg,"saldo_seg":data.takt_seg-cycle,
                "acima_takt":cycle>data.takt_seg}
    raise ValueError("Unknown study")


def lean_metrics(db,reference):
    counts=Counter()
    wastes=Counter()
    kinds=Counter()
    late=met=reviewed=0
    for (raw,) in db.execute("SELECT registro FROM lean_studies LIMIT 301"):
        r=json.loads(raw)
        counts[r["status"]]+=1
        kinds[r["tipo"]]+=1
        if sum(counts.values())>MAX_STUDIES:
            raise ValueError("Study limit exceeded")
        late+=r["status"] in ACTIVE and r["prazo"]<reference
        if r["tipo"]=="kaizen":
            wastes[r["desperdicio"]]+=1
            if r["status"]=="concluido":
                reviewed+=1
                met+=r["meta_atingida"] is True
    return {"estudos_lean":sum(counts.values()),"lean_rascunhos":counts["rascunho"],
            "lean_em_revisao":counts["em_revisao"],"lean_concluidos":counts["concluido"],
            "lean_rejeitados":counts["rejeitado"],"lean_cancelados":counts["cancelado"],"lean_atrasados":late,
            "kaizens":kinds["kaizen"],"kaizens_revisados":reviewed,"kaizens_meta_atingida":met,
            "kaizens_meta_atingida_pct":round(100*met/reviewed,2) if reviewed else None,
            "estudos_spaghetti":kinds["spaghetti"],"estudos_smed":kinds["smed"],
            "estudos_kanban":kinds["kanban"],"trabalhos_padronizados":kinds["trabalho_padronizado"],
            **{"desperdicio_"+w:wastes[w] for w in WASTES}}


class LeanStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            identity=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity==APP_ID and version==1:
                if not {"lean_studies","lean_events"}<=tables:
                    raise sqlite3.DatabaseError("Invalid Lean schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new Lean database")
            db.execute("CREATE TABLE lean_studies(codigo TEXT PRIMARY KEY, original TEXT NOT NULL, registro TEXT NOT NULL)")
            db.execute("""CREATE TABLE lean_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT UNIQUE NOT NULL,codigo TEXT NOT NULL,payload TEXT NOT NULL,resultado TEXT NOT NULL,
                FOREIGN KEY(codigo) REFERENCES lean_studies(codigo))""")
            db.execute("CREATE INDEX lean_history ON lean_events(codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db,db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _get(db,code):
        row=db.execute("SELECT registro FROM lean_studies WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise LeanMissing("Study not registered")
        return json.loads(row[0])

    @staticmethod
    def _list(db):
        records=[json.loads(r[0]) for r in db.execute("SELECT registro FROM lean_studies ORDER BY codigo LIMIT 301")]
        if len(records)>MAX_STUDIES:
            raise sqlite3.DatabaseError("Study limit exceeded")
        return records

    def create(self,data):
        original=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT original,registro FROM lean_studies WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old[0]!=original:
                    raise LeanConflict("Study code immutable")
                return json.loads(old[1])
            records=self._list(db)
            if len(records)>=MAX_STUDIES:
                raise LeanConflict("Study limit")
            if isinstance(data,Standard):
                previous=sorted((r for r in records if r["tipo"]==data.tipo and r["processo"]==data.processo),key=lambda r:r["revisao"])
                if data.revisao!=(previous[-1]["revisao"]+1 if previous else 1) or (previous and previous[-1]["status"] in ACTIVE):
                    raise LeanConflict("Sequential review versions required")
            record={**data.model_dump(mode="json"),"status":"rascunho","analise":analyze(data),
                    "resultado_declarado":None,"meta_atingida":None,"revisor_demo":None,"criado_em":now()}
            saved=canonical(record)
            db.execute("INSERT INTO lean_studies VALUES (?,?,?)",(data.codigo,original,saved))
            return json.loads(saved)

    def event(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT payload,resultado FROM lean_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
            if old:
                if old[0]!=payload:
                    raise LeanConflict("Operation ID conflict")
                return json.loads(old[1])
            r=self._get(db,data.codigo)
            state=r["status"]
            owner=data.ator_demo==r["responsavel_demo"]
            measured=data.resultado_declarado is not None
            expects_measurement=data.acao=="submeter" and r["tipo"]=="kaizen"
            if state!=data.estado_esperado or measured!=expects_measurement:
                raise LeanConflict("State or measurement conflict")
            if data.acao=="submeter" and owner and state=="rascunho":
                r["status"]="em_revisao"
                r["resultado_declarado"]=data.resultado_declarado
            elif data.acao in {"aprovar","rejeitar"} and not owner and state=="em_revisao":
                r["status"]="concluido" if data.acao=="aprovar" else "rejeitado"
                r["revisor_demo"]=data.ator_demo
                if r["tipo"]=="kaizen" and data.acao=="aprovar":
                    r["meta_atingida"]=(r["resultado_declarado"]<=r["meta"] if r["direcao"]=="reduzir" else r["resultado_declarado"]>=r["meta"])
            elif data.acao=="cancelar" and owner and state=="rascunho":
                r["status"]="cancelado"
            else:
                raise LeanConflict("Action or declared actor conflict")
            db.execute("UPDATE lean_studies SET registro=? WHERE codigo=?",(canonical(r),r["codigo"]))
            e={**data.model_dump(mode="json"),"estado_novo":r["status"],"meta_atingida":r["meta_atingida"],"registrado_em":now()}
            cursor=db.execute("INSERT INTO lean_events(operacao_id,codigo,payload,resultado) VALUES (?,?,?,?)",
                              (data.operacao_id,data.codigo,payload,canonical(e)))
            e["sequencia"]=cursor.lastrowid
            saved=canonical(e)
            db.execute("UPDATE lean_events SET resultado=? WHERE sequencia=?",(saved,cursor.lastrowid))
            return json.loads(saved)

    def studies(self):
        with self.connection() as db:
            return self._list(db)

    def detail(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"estudo":self._get(db,code),"eventos":[json.loads(row[0]) for row in db.execute(
                "SELECT resultado FROM lean_events WHERE codigo=? ORDER BY sequencia",(code,))]}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return lean_metrics(db,reference)
