"""IND17: synthetic CRM, commercial requests and after-sales; no real sales."""
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date, Priority
from app.quality_audits import Simulation, OperationID
from app.production_planning import APP_ID as PCP_ID, read_source
from app.warehouse import APP_ID as WAREHOUSE_ID

APP_ID = 0x5152504E
LIMITS = {"crm_clients":200,"crm_opportunities":500,"crm_requests":500,"crm_tickets":500}
TABLES = set(LIMITS)|{"crm_events"}
Kind = Literal["oportunidade","pedido","atendimento"]
TABLE = {"oportunidade":"crm_opportunities","pedido":"crm_requests","atendimento":"crm_tickets"}
OP_STEPS = {"prospeccao":"qualificacao","qualificacao":"proposta","proposta":"negociacao"}
OP_ACTIVE = set(OP_STEPS)|{"negociacao"}
REQ_ACTIVE = {"solicitado"}
TICKET_ACTIVE = {"aberto","em_atendimento","em_revisao"}
State = Literal["prospeccao","qualificacao","proposta","negociacao","ganha","perdida",
                "solicitado","aprovado_simulacao","rejeitado","aberto","em_atendimento","em_revisao","encerrado","cancelado"]


class CommercialConflict(ValueError):
    pass


class CommercialMissing(ValueError):
    pass


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)


class Client(Simulation):
    codigo: Code
    segmento: Literal["industria","comercio","servicos","outros"]
    porte: Literal["pequeno","medio","grande","nao_informado"]


class Dated(Simulation):
    codigo: Code
    responsavel_demo: Code
    data_abertura: DateText
    prazo: DateText

    @field_validator("data_abertura","prazo")
    @classmethod
    def valid_date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def valid_deadline(self):
        if self.prazo < self.data_abertura:
            raise ValueError("Deadline before opening")
        return self


class Opportunity(Dated):
    cliente: Code
    produto_demo: Code
    quantidade: Annotated[int,Field(ge=1,le=1_000_000)]
    valor_estimado_centavos: Annotated[int,Field(ge=0,le=1_000_000_000)]
    origem: Literal["indicacao","prospeccao","canal_digital","renovacao","outros"]


class CommercialRequest(Dated):
    oportunidade: Code
    ordem_pcp_demo: Code | None = None
    separacao_demo: Code | None = None


class Ticket(Dated):
    cliente: Code
    pedido: Code | None = None
    categoria: Literal["duvida","qualidade","entrega","suporte","outros"]
    prioridade: Priority


class Event(Simulation):
    tipo: Kind
    codigo: Code
    operacao_id: OperationID
    estado_esperado: State
    acao: Literal["avancar","ganhar","perder","aprovar","rejeitar","iniciar","resolver","encerrar","devolver","cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText

    @field_validator("data_evento")
    @classmethod
    def date(cls,v):
        return checked_date(v)


def records(db,table):
    result=[]
    for raw, in db.execute(f"SELECT registro FROM {table} ORDER BY codigo LIMIT ?",(LIMITS[table]+1,)):
        result.append(json.loads(raw))
    if len(result)>LIMITS[table]:
        raise ValueError("Commercial record limit exceeded")
    return result


def commercial_metrics(db,reference):
    opportunities=records(db,"crm_opportunities")
    requests=records(db,"crm_requests")
    tickets=records(db,"crm_tickets")
    op=Counter(r["status"] for r in opportunities)
    req=Counter(r["status"] for r in requests)
    t=Counter(r["status"] for r in tickets)
    closed=t["encerrado"]
    on_time=sum(r["status"]=="encerrado" and r["data_encerramento"]<=r["prazo"] for r in tickets)
    decided=op["ganha"]+op["perdida"]
    return {"crm_clientes":len(records(db,"crm_clients")),
            "crm_oportunidades":len(opportunities),"crm_prospeccao":op["prospeccao"],"crm_qualificacao":op["qualificacao"],
            "crm_propostas":op["proposta"],"crm_negociacao":op["negociacao"],
            "crm_ganhas":op["ganha"],"crm_perdidas":op["perdida"],"crm_oportunidades_canceladas":op["cancelado"],
            "crm_conversao_pct":round(100*op["ganha"]/decided,2) if decided else None,
            "crm_oportunidades_atrasadas":sum(r["status"] in OP_ACTIVE and r["prazo"]<reference for r in opportunities),
            "crm_pedidos":len(requests),"crm_pedidos_pendentes":req["solicitado"],"crm_pedidos_aprovados":req["aprovado_simulacao"],
            "crm_pedidos_rejeitados":req["rejeitado"],"crm_pedidos_cancelados":req["cancelado"],
            "crm_pedidos_atrasados":sum(r["status"] in REQ_ACTIVE and r["prazo"]<reference for r in requests),
            "crm_atendimentos":len(tickets),"crm_atendimentos_abertos":t["aberto"],"crm_atendimentos_em_curso":t["em_atendimento"],
            "crm_atendimentos_em_revisao":t["em_revisao"],"crm_atendimentos_encerrados":closed,"crm_atendimentos_cancelados":t["cancelado"],
            "crm_atendimentos_atrasados":sum(r["status"] in TICKET_ACTIVE and r["prazo"]<reference for r in tickets),
            "crm_sla_pct":round(100*on_time/closed,2) if closed else None}


class CommercialStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.tx() as db:
            identity=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity==APP_ID and version==1:
                if not TABLES<=tables:
                    raise sqlite3.DatabaseError("Invalid CRM schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new CRM database")
            db.execute("CREATE TABLE crm_clients(codigo TEXT PRIMARY KEY,original TEXT NOT NULL,registro TEXT NOT NULL)")
            db.execute("""CREATE TABLE crm_opportunities(codigo TEXT PRIMARY KEY,cliente TEXT NOT NULL REFERENCES crm_clients(codigo),
                original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE crm_requests(codigo TEXT PRIMARY KEY,oportunidade TEXT NOT NULL UNIQUE REFERENCES crm_opportunities(codigo),
                original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE crm_tickets(codigo TEXT PRIMARY KEY,cliente TEXT NOT NULL REFERENCES crm_clients(codigo),
                pedido TEXT REFERENCES crm_requests(codigo),original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE crm_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,operacao_id TEXT UNIQUE NOT NULL,
                tipo TEXT NOT NULL,codigo TEXT NOT NULL,payload TEXT NOT NULL,resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX crm_event_history ON crm_events(tipo,codigo,sequencia)")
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
    def _get(db,table,code):
        row=db.execute(f"SELECT registro FROM {table} WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise CommercialMissing("CRM record missing")
        return json.loads(row[0])

    @staticmethod
    def _existing(db,table,code,original):
        row=db.execute(f"SELECT original,registro FROM {table} WHERE codigo=?",(code,)).fetchone()
        if row:
            if row[0]!=original:
                raise CommercialConflict("Immutable code conflict")
            return json.loads(row[1])
        if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]>=LIMITS[table]:
            raise CommercialConflict("CRM limit")
        return None

    def create(self,d):
        if isinstance(d,Client):
            table="crm_clients"
        elif isinstance(d,Opportunity):
            table="crm_opportunities"
        elif isinstance(d,CommercialRequest):
            table="crm_requests"
        elif isinstance(d,Ticket):
            table="crm_tickets"
        else:
            raise ValueError("Unknown CRM input")
        payload=d.model_dump(mode="json")
        original=canonical(payload)
        with self.tx() as db:
            prior=self._existing(db,table,d.codigo,original)
            if prior:
                return prior
            r={**payload,"criado_em":now()}
            columns=["codigo"]
            values=[d.codigo]
            if isinstance(d,Opportunity):
                self._get(db,"crm_clients",d.cliente)
                columns+=["cliente"];values+=[d.cliente]
                r.update(status="prospeccao",moeda="BRL")
            elif isinstance(d,CommercialRequest):
                op=self._get(db,"crm_opportunities",d.oportunidade)
                if op["status"]!="ganha" or d.data_abertura<op["data_ultimo_evento"]:
                    raise CommercialConflict("Opportunity not won or invalid date")
                if db.execute("SELECT 1 FROM crm_requests WHERE oportunidade=?",(d.oportunidade,)).fetchone():
                    raise CommercialConflict("Opportunity already has a request")
                columns+=["oportunidade"];values+=[d.oportunidade]
                r.update(status="solicitado",cliente=op["cliente"],produto_demo=op["produto_demo"],quantidade=op["quantidade"])
            elif isinstance(d,Ticket):
                self._get(db,"crm_clients",d.cliente)
                if d.pedido:
                    req=self._get(db,"crm_requests",d.pedido)
                    if req["cliente"]!=d.cliente or req["status"]!="aprovado_simulacao" or d.data_abertura<req["data_ultimo_evento"]:
                        raise CommercialConflict("Ticket request mismatch")
                columns+=["cliente","pedido"];values+=[d.cliente,d.pedido]
                r.update(status="aberto",data_encerramento=None)
            if not isinstance(d,Client):
                r.update(data_ultimo_evento=d.data_abertura,revisor_demo=None)
            saved=canonical(r)
            columns+=["original","registro"];values+=[original,saved]
            db.execute(f"INSERT INTO {table}({','.join(columns)}) VALUES({','.join('?' for _ in values)})",values)
            return json.loads(saved)

    def event(self,d):
        original=canonical(d.model_dump(mode="json"))
        with self.tx() as db:
            prior=db.execute("SELECT payload,resultado FROM crm_events WHERE operacao_id=?",(d.operacao_id,)).fetchone()
            if prior:
                if prior[0]!=original:
                    raise CommercialConflict("Operation ID conflict")
                return json.loads(prior[1])
            table=TABLE[d.tipo]
            r=self._get(db,table,d.codigo)
            state=r["status"]
            if state!=d.estado_esperado or d.data_evento<r["data_ultimo_evento"]:
                raise CommercialConflict("State or date conflict")
            owner=d.ator_demo==r["responsavel_demo"]
            action=d.acao
            next_state=None
            if d.tipo=="oportunidade":
                if owner and state in OP_STEPS and action=="avancar":
                    next_state=OP_STEPS[state]
                elif not owner and state=="negociacao" and action in {"ganhar","perder"}:
                    next_state="ganha" if action=="ganhar" else "perdida"
                    r["revisor_demo"]=d.ator_demo
                elif owner and state in OP_ACTIVE and action=="cancelar":
                    next_state="cancelado"
            elif d.tipo=="pedido":
                if state=="solicitado" and not owner and action in {"aprovar","rejeitar"}:
                    next_state="aprovado_simulacao" if action=="aprovar" else "rejeitado"
                    r["revisor_demo"]=d.ator_demo
                elif state=="solicitado" and owner and action=="cancelar":
                    next_state="cancelado"
            else:
                if owner and state=="aberto" and action=="iniciar":
                    next_state="em_atendimento"
                elif owner and state=="em_atendimento" and action=="resolver":
                    next_state="em_revisao"
                elif not owner and state=="em_revisao" and action in {"encerrar","devolver"}:
                    next_state="encerrado" if action=="encerrar" else "em_atendimento"
                    if next_state=="encerrado":
                        r.update(data_encerramento=d.data_evento,revisor_demo=d.ator_demo)
                elif owner and state in {"aberto","em_atendimento"} and action=="cancelar":
                    next_state="cancelado"
            if next_state is None:
                raise CommercialConflict("Invalid transition or declared actor")
            # Bound reopen cycles and history without silently dropping events.
            event_count=db.execute("SELECT count(*) FROM crm_events WHERE tipo=? AND codigo=?",(d.tipo,d.codigo)).fetchone()[0]
            if event_count>=50 or (action=="devolver" and event_count>=47):
                raise CommercialConflict("Event limit")
            r.update(status=next_state,data_ultimo_evento=d.data_evento)
            db.execute(f"UPDATE {table} SET registro=? WHERE codigo=?",(canonical(r),d.codigo))
            e={**d.model_dump(mode="json"),"estado_novo":next_state,"registrado_em":now()}
            row=db.execute("INSERT INTO crm_events(operacao_id,tipo,codigo,payload,resultado) VALUES(?,?,?,?,?)",
                           (d.operacao_id,d.tipo,d.codigo,original,canonical(e)))
            e["sequencia"]=row.lastrowid
            saved=canonical(e)
            db.execute("UPDATE crm_events SET resultado=? WHERE sequencia=?",(saved,row.lastrowid))
            return json.loads(saved)

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return dict(zip(("clientes","oportunidades","pedidos","atendimentos"),(records(db,t) for t in LIMITS)))

    def detail(self,kind,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"registro":self._get(db,TABLE[kind],code),"eventos":[json.loads(row[0]) for row in db.execute(
                "SELECT resultado FROM crm_events WHERE tipo=? AND codigo=? ORDER BY sequencia",(kind,code))]}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return commercial_metrics(db,reference)


def context(order=None,pick=None,environ=None):
    env=os.environ if environ is None else environ
    def production(db):
        row=db.execute("SELECT registro FROM production_orders WHERE codigo=?",(order,)).fetchone()
        if not row:
            return {"encontrado":False}
        r=json.loads(row[0])
        return {"encontrado":True,"situacao":r["status"],"produto_demo":r["produto"],"demanda":r["demanda"],
                "conformes_declarados":r["resultado"]["conformes"] if r["resultado"] else None}

    def warehouse(db):
        row=db.execute("SELECT status,material,unidade,quantidade FROM warehouse_picks WHERE codigo=?",(pick,)).fetchone()
        return {"encontrado":True,"situacao":row[0],"material":row[1],"unidade":row[2],"quantidade":row[3]} if row else {"encontrado":False}

    missing={"status":"nao_solicitada","dados":None}
    return {"pcp":read_source(env,"QUALITYRPA_PRODUCTION_PLAN_PATH",PCP_ID,
                 {"production_orders","production_shifts","production_events"},production) if order else missing,
            "logistica":read_source(env,"QUALITYRPA_WAREHOUSE_PATH",WAREHOUSE_ID,
                 {"warehouse_locations","warehouse_lots","warehouse_picks","warehouse_allocations","warehouse_events","warehouse_counts"},warehouse) if pick else missing,
            "somente_leitura":True,"vinculo_operacional_verificado":False,"entrega_confirmada":False}
