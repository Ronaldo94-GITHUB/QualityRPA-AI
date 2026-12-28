"""IND18: scenario-based risk, mitigation, incident and continuity exercises."""
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Simulation, OperationID
from app.production_planning import APP_ID as PCP_ID, read_source
from app.work_orders import APP_ID as OS_ID
from app.nonconformities import APP_ID as NC_ID

APP_ID = 0x5152504F
LIMITS={"risk_register":300,"risk_mitigations":600,"risk_incidents":500,"risk_continuity":300}
TABLES=set(LIMITS)|{"risk_events"}
Kind=Literal["risco","mitigacao","incidente","continuidade"]
TABLE=dict(zip(("risco","mitigacao","incidente","continuidade"),LIMITS))
Rating=Annotated[int,Field(ge=1,le=5)]
Minutes=Annotated[int,Field(ge=0,le=525600)]
PositiveMinutes=Annotated[int,Field(ge=1,le=525600)]
State=Literal["identificado","em_tratamento","em_revisao","monitorado","planejado","em_simulacao","revisado",
              "aberto","em_analise","encerrado","cancelado"]
RISK_ACTIVE={"identificado","em_tratamento","em_revisao","monitorado"}
OTHER_ACTIVE={"planejado","em_simulacao","em_revisao","aberto","em_analise"}


class RiskConflict(ValueError):
    pass


class RiskMissing(ValueError):
    pass


def canonical(data):
    return json.dumps(data,sort_keys=True,separators=(",",":"),ensure_ascii=True)


def assessment(probability,impact):
    score=probability*impact
    level="baixo" if score<=4 else "moderado" if score<=9 else "alto" if score<=16 else "critico"
    return {"probabilidade":probability,"impacto":impact,"pontuacao":score,"nivel":level}


class Dated(Simulation):
    codigo: Code
    responsavel_demo: Code
    data_abertura: DateText
    prazo: DateText

    @field_validator("data_abertura","prazo")
    @classmethod
    def date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def order(self):
        if self.prazo<self.data_abertura:
            raise ValueError("Deadline precedes opening")
        return self


class Risk(Dated):
    processo_demo: Code
    categoria: Literal["operacional","manutencao","qualidade","suprimentos","administrativo","tecnologia","ambiental","continuidade"]
    probabilidade: Rating
    impacto: Rating


class Mitigation(Dated):
    risco: Code
    estrategia: Literal["evitar","reduzir","transferir","aceitar"]
    controle_demo: Code


class Incident(Dated):
    risco: Code
    categoria: Literal["indisponibilidade","desvio_qualidade","atraso","falha_processo","interrupcao_tecnologica","outros"]
    impacto_declarado: Rating


class Continuity(Dated):
    risco: Code
    cenario_demo: Code
    procedimento_demo: Code
    rto_objetivo_min: PositiveMinutes
    rpo_objetivo_min: Minutes


class Event(Simulation):
    tipo: Kind
    codigo: Code
    operacao_id: OperationID
    estado_esperado: State
    acao: Literal["iniciar","submeter","aprovar","devolver","reabrir","cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText
    probabilidade_residual: Rating | None = None
    impacto_residual: Rating | None = None
    rto_exercicio_min: Minutes | None = None
    rpo_exercicio_min: Minutes | None = None

    @field_validator("data_evento")
    @classmethod
    def date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def exact_inputs(self):
        risk_input=(self.probabilidade_residual,self.impacto_residual)
        exercise=(self.rto_exercicio_min,self.rpo_exercicio_min)
        if self.tipo=="risco" and self.acao=="submeter":
            if any(x is None for x in risk_input):
                raise ValueError("Residual assessment required")
        elif any(x is not None for x in risk_input):
            raise ValueError("Unexpected residual assessment")
        if self.tipo=="continuidade" and self.acao=="submeter":
            if any(x is None for x in exercise):
                raise ValueError("Exercise measurements required")
        elif any(x is not None for x in exercise):
            raise ValueError("Unexpected exercise measurements")
        return self


def records(db,table):
    out=[json.loads(raw) for raw, in db.execute(f"SELECT registro FROM {table} ORDER BY codigo LIMIT ?",(LIMITS[table]+1,))]
    if len(out)>LIMITS[table]:
        raise ValueError("Risk ledger limit exceeded")
    return out


def risk_metrics(db,reference):
    risks=records(db,"risk_register")
    mitigations=records(db,"risk_mitigations")
    incidents=records(db,"risk_incidents")
    continuity=records(db,"risk_continuity")
    active=[r for r in risks if r["status"] in RISK_ACTIVE]
    # Pending, reopened and unreviewed scenarios retain their inherent score.
    levels=Counter((r["residual_revisado"] if r["status"]=="monitorado" else r["inerente"])["nivel"] for r in active)
    matrix=[[0 for _ in range(5)] for _ in range(5)]
    for r in active:
        a=r["residual_revisado"] if r["status"]=="monitorado" else r["inerente"]
        matrix[a["probabilidade"]-1][a["impacto"]-1]+=1
    monitored=[r for r in active if r["status"]=="monitorado"]
    reviewed=[r for r in continuity if r["status"]=="revisado"]
    both=sum(r["exercicio_revisado"]["metas_atingidas"] for r in reviewed)
    m={"riscos_total":len(risks),"riscos_ativos":len(active),"riscos_monitorados":len(monitored),
       "riscos_baixos":levels["baixo"],"riscos_moderados":levels["moderado"],"riscos_altos":levels["alto"],"riscos_criticos":levels["critico"],
       "riscos_revisoes_atrasadas":sum(r["status"] in {"identificado","em_tratamento","em_revisao"} and r["prazo"]<reference for r in active),
       "mitigacoes_total":len(mitigations),"mitigacoes_revisadas":sum(r["status"]=="revisado" for r in mitigations),
       "mitigacoes_atrasadas":sum(r["status"] in OTHER_ACTIVE and r["prazo"]<reference for r in mitigations),
       "incidentes_total":len(incidents),"incidentes_abertos":sum(r["status"] in OTHER_ACTIVE for r in incidents),
       "incidentes_encerrados":sum(r["status"]=="encerrado" for r in incidents),
       "incidentes_atrasados":sum(r["status"] in OTHER_ACTIVE and r["prazo"]<reference for r in incidents),
       "continuidade_planos":len(continuity),"continuidade_exercicios_revisados":len(reviewed),
       "continuidade_metas_atingidas":both,"continuidade_metas_pct":round(100*both/len(reviewed),2) if reviewed else None,
       "continuidade_atrasadas":sum(r["status"] in OTHER_ACTIVE and r["prazo"]<reference for r in continuity)}
    # Return scalar counts for the executive report; the UI derives the matrix from named cells.
    m.update({f"matriz_p{p+1}_i{i+1}":matrix[p][i] for p in range(5) for i in range(5)})
    return m


class RiskStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.tx() as db:
            ident=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if ident==APP_ID and version==1:
                if not TABLES<=tables:
                    raise sqlite3.DatabaseError("Invalid risk schema")
                return
            if ident or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new risk database")
            db.execute("CREATE TABLE risk_register(codigo TEXT PRIMARY KEY,original TEXT NOT NULL,registro TEXT NOT NULL)")
            for table in ("risk_mitigations","risk_incidents","risk_continuity"):
                db.execute(f"""CREATE TABLE {table}(codigo TEXT PRIMARY KEY,risco TEXT NOT NULL REFERENCES risk_register(codigo),
                    original TEXT NOT NULL,registro TEXT NOT NULL)""")
                db.execute(f"CREATE INDEX {table}_parent ON {table}(risco)")
            db.execute("""CREATE TABLE risk_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,operacao_id TEXT UNIQUE NOT NULL,
                tipo TEXT NOT NULL,codigo TEXT NOT NULL,payload TEXT NOT NULL,resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX risk_event_history ON risk_events(tipo,codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            yield db

    @contextmanager
    def tx(self):
        with self.connection() as db,db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def get(db,table,code):
        row=db.execute(f"SELECT registro FROM {table} WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise RiskMissing("Record missing")
        return json.loads(row[0])

    def create(self,d):
        table="risk_register" if isinstance(d,Risk) else "risk_mitigations" if isinstance(d,Mitigation) else "risk_incidents" if isinstance(d,Incident) else "risk_continuity"
        if not isinstance(d,(Risk,Mitigation,Incident,Continuity)):
            raise ValueError("Unknown risk input")
        original=canonical(d.model_dump(mode="json"))
        with self.tx() as db:
            result=db.execute(f"SELECT original,registro FROM {table} WHERE codigo=?",(d.codigo,)).fetchone()
            if result:
                if result[0]!=original:
                    raise RiskConflict("Immutable code conflict")
                return json.loads(result[1])
            if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]>=LIMITS[table]:
                raise RiskConflict("Risk record limit")
            r={**d.model_dump(mode="json"),"criado_em":now(),"data_ultimo_evento":d.data_abertura,"revisor_demo":None}
            if isinstance(d,Risk):
                r.update(status="identificado",inerente=assessment(d.probabilidade,d.impacto),residual_pendente=None,residual_revisado=None)
                saved=canonical(r)
                db.execute("INSERT INTO risk_register VALUES(?,?,?)",(d.codigo,original,saved))
            else:
                risk=self.get(db,"risk_register",d.risco)
                if risk["status"]=="cancelado" or d.data_abertura<risk["data_abertura"]:
                    raise RiskConflict("Risk unavailable or invalid date")
                if isinstance(d,Mitigation) and (risk["status"] not in {"identificado","em_tratamento"} or d.data_abertura<risk["data_ultimo_evento"]):
                    raise RiskConflict("Risk not in planning stage")
                r.update(status="aberto" if isinstance(d,Incident) else "planejado")
                if isinstance(d,Continuity):
                    r.update(exercicio_pendente=None,exercicio_revisado=None)
                saved=canonical(r)
                db.execute(f"INSERT INTO {table} VALUES(?,?,?,?)",(d.codigo,d.risco,original,saved))
            return json.loads(saved)

    def event(self,d):
        payload=canonical(d.model_dump(mode="json"))
        with self.tx() as db:
            previous=db.execute("SELECT payload,resultado FROM risk_events WHERE operacao_id=?",(d.operacao_id,)).fetchone()
            if previous:
                if previous[0]!=payload:
                    raise RiskConflict("Operation ID conflict")
                return json.loads(previous[1])
            table=TABLE[d.tipo]
            r=self.get(db,table,d.codigo)
            s=r["status"]
            action=d.acao
            owner=d.ator_demo==r["responsavel_demo"]
            if s!=d.estado_esperado or d.data_evento<r["data_ultimo_evento"]:
                raise RiskConflict("State or date conflict")
            next_state=None
            if d.tipo=="risco":
                if s=="identificado" and owner and action=="iniciar":
                    next_state="em_tratamento"
                elif s=="em_tratamento" and owner and action=="submeter":
                    ms=[json.loads(x[0]) for x in db.execute("SELECT registro FROM risk_mitigations WHERE risco=?",(d.codigo,))]
                    if not any(m["status"]=="revisado" for m in ms) or any(m["status"] not in {"revisado","cancelado"} or m["data_ultimo_evento"]>d.data_evento for m in ms):
                        raise RiskConflict("Mitigation review required")
                    r["residual_pendente"]=assessment(d.probabilidade_residual,d.impacto_residual)
                    next_state="em_revisao"
                elif s=="em_revisao" and not owner and action in {"aprovar","devolver"}:
                    if action=="aprovar":
                        r["residual_revisado"]=r["residual_pendente"]
                        r["revisor_demo"]=d.ator_demo
                        next_state="monitorado"
                    else:
                        next_state="em_tratamento"
                    r["residual_pendente"]=None
                elif s=="monitorado" and owner and action=="reabrir":
                    # Preserve old decisions in event history, not as current residual.
                    r.update(residual_revisado=None,revisor_demo=None)
                    next_state="em_tratamento"
                elif s=="identificado" and owner and action=="cancelar":
                    if any(db.execute(f"SELECT 1 FROM {t} WHERE risco=? LIMIT 1",(d.codigo,)).fetchone() for t in ("risk_mitigations","risk_incidents","risk_continuity")):
                        raise RiskConflict("Risk has linked records")
                    next_state="cancelado"
            else:
                initial="aberto" if d.tipo=="incidente" else "planejado"
                working="em_analise" if d.tipo=="incidente" else "em_simulacao"
                final="encerrado" if d.tipo=="incidente" else "revisado"
                if owner and s==initial and action=="iniciar":
                    next_state=working
                elif owner and s==working and action=="submeter":
                    if d.tipo=="continuidade":
                        r["exercicio_pendente"]={"rto_min":d.rto_exercicio_min,"rpo_min":d.rpo_exercicio_min,
                            "metas_atingidas":d.rto_exercicio_min<=r["rto_objetivo_min"] and d.rpo_exercicio_min<=r["rpo_objetivo_min"]}
                    next_state="em_revisao"
                elif not owner and s=="em_revisao" and action in {"aprovar","devolver"}:
                    next_state=final if action=="aprovar" else working
                    if action=="aprovar":
                        r["revisor_demo"]=d.ator_demo
                        if d.tipo=="continuidade":
                            r["exercicio_revisado"]=r["exercicio_pendente"]
                    if d.tipo=="continuidade":
                        r["exercicio_pendente"]=None
                elif owner and s in {initial,working} and action=="cancelar":
                    next_state="cancelado"
            if next_state is None:
                raise RiskConflict("Invalid transition or declared actor")
            count=db.execute("SELECT count(*) FROM risk_events WHERE tipo=? AND codigo=?",(d.tipo,d.codigo)).fetchone()[0]
            if count>=50 or (action in {"devolver","reabrir"} and count>=46):
                raise RiskConflict("Risk history limit")
            r.update(status=next_state,data_ultimo_evento=d.data_evento)
            db.execute(f"UPDATE {table} SET registro=? WHERE codigo=?",(canonical(r),d.codigo))
            e={**d.model_dump(mode="json"),"estado_novo":next_state,"registrado_em":now()}
            if d.tipo=="risco" and action=="aprovar":
                e["residual_revisado"]=r["residual_revisado"]
            if d.tipo=="continuidade" and action=="aprovar":
                e["exercicio_revisado"]=r["exercicio_revisado"]
            row=db.execute("INSERT INTO risk_events(operacao_id,tipo,codigo,payload,resultado) VALUES(?,?,?,?,?)",
                           (d.operacao_id,d.tipo,d.codigo,payload,canonical(e)))
            e["sequencia"]=row.lastrowid
            saved=canonical(e)
            db.execute("UPDATE risk_events SET resultado=? WHERE sequencia=?",(saved,row.lastrowid))
            return json.loads(saved)

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return dict(zip(("riscos","mitigacoes","incidentes","continuidade"),(records(db,t) for t in LIMITS)))

    def detail(self,kind,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"registro":self.get(db,TABLE[kind],code),"eventos":[json.loads(r[0]) for r in db.execute(
                "SELECT resultado FROM risk_events WHERE tipo=? AND codigo=? ORDER BY sequencia",(kind,code))]}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return risk_metrics(db,reference)


def context(kind,code,environ=None):
    env=os.environ if environ is None else environ
    def pcp(db):
        row=db.execute("SELECT registro FROM production_orders WHERE codigo=?",(code,)).fetchone()
        if not row:
            return {"encontrado":False}
        r=json.loads(row[0])
        return {"encontrado":True,"situacao":r["status"],"demanda":r["demanda"],"conformes_declarados":r["resultado"]["conformes"] if r["resultado"] else None}
    def os_order(db):
        row=db.execute("SELECT tipo,status,duracao_minutos FROM orders WHERE codigo=?",(code,)).fetchone()
        return {"encontrado":True,"tipo":row[0],"situacao":row[1],"duracao_planejada_min":row[2]} if row else {"encontrado":False}
    def nc(db):
        row=db.execute("SELECT status,amostra_inicial,nao_conformes_inicial FROM nc_records WHERE codigo=?",(code,)).fetchone()
        return {"encontrado":True,"situacao":row[0],"amostra_inicial":row[1],"nao_conformes_inicial":row[2]} if row else {"encontrado":False}
    sources={"producao":("QUALITYRPA_PRODUCTION_PLAN_PATH",PCP_ID,{"production_shifts","production_orders","production_events"},pcp),
             "manutencao":("QUALITYRPA_WORK_ORDERS_PATH",OS_ID,{"orders","order_events"},os_order),
             "qualidade":("QUALITYRPA_NC_PATH",NC_ID,{"nc_records","nc_events"},nc)}
    var,identity,tables,fn=sources[kind]
    return {"referencia":read_source(env,var,identity,tables,fn),"tipo":kind,"codigo_demo":code,
            "somente_leitura":True,"vinculo_verificado":False,"risco_calculado_automaticamente":False}
