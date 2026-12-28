"""IND13: synthetic finite shift capacity and production-order planning."""
import json
import os
import sqlite3
import time
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, APPLICATION_ID as INVENTORY_ID, now
from app.assets import APP_ID as ASSET_ID
from app.maintenance_planning import DateText, Priority, PRIORITY_ORDER, checked_date
from app.quality_audits import Simulation, Strict, OperationID

APP_ID = 0x5152504A
MAX_SHIFTS, MAX_ORDERS = 200, 500
State = Literal["planejada","aprovada_simulacao","em_simulacao","concluida","cancelada"]
ACTIVE = {"planejada","aprovada_simulacao","em_simulacao"}
Quantity = Annotated[int,Field(ge=1,le=1_000_000)]
Count = Annotated[int,Field(ge=0,le=1_000_000)]
LEDGER_PATHS = ("QUALITYRPA_HISTORY_PATH","QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_AI_AUDIT_PATH",
                "QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH","QUALITYRPA_WORK_ORDERS_PATH",
                "QUALITYRPA_PURCHASING_PATH","QUALITYRPA_NC_PATH","QUALITYRPA_SGQ_AUDIT_PATH",
                "QUALITYRPA_ADMIN_PATH","QUALITYRPA_PROJECTS_PATH","QUALITYRPA_ENGINEERING_PATH",
                "QUALITYRPA_PRODUCTION_PLAN_PATH","QUALITYRPA_LEAN_PATH","QUALITYRPA_WAREHOUSE_PATH","QUALITYRPA_COSTS_PATH","QUALITYRPA_CRM_PATH","QUALITYRPA_RISK_PATH","QUALITYRPA_RESOURCES_PATH","QUALITYRPA_SKILLS_PATH")


class PlanningConflict(ValueError):
    pass


class PlanningMissing(ValueError):
    pass


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)


class Shift(Simulation):
    codigo: Code
    equipamento: Code
    data: DateText
    inicio_minuto: Annotated[int,Field(ge=0,le=1439)]
    fim_minuto: Annotated[int,Field(ge=1,le=1440)]
    paradas_minutos: Annotated[int,Field(ge=0,le=1439)]

    @field_validator("data")
    @classmethod
    def date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def positive_capacity(self):
        if self.fim_minuto-self.inicio_minuto<=self.paradas_minutos:
            raise ValueError("Shift must have positive net time within one day")
        return self


class Component(Strict):
    codigo: Code
    unidade: Literal["UN","KG","M","L"]
    quantidade_por_unidade: Quantity


class Order(Simulation):
    codigo: Code
    turno: Code
    produto: Code
    responsavel_demo: Code
    prioridade: Priority
    prazo: DateText
    demanda: Quantity
    ciclo_seg: Annotated[int,Field(ge=1,le=86400)]
    setup_seg: Annotated[int,Field(ge=0,le=86400)]
    materiais: Annotated[list[Component],Field(max_length=10)]

    @field_validator("prazo")
    @classmethod
    def date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def valid_bom(self):
        if len({m.codigo for m in self.materiais})!=len(self.materiais):
            raise ValueError("Duplicate material")
        return self


class Event(Simulation):
    operacao_id: OperationID
    codigo: Code
    estado_esperado: State
    acao: Literal["aprovar","iniciar","concluir","cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    total_declarado: Count | None = None
    conformes_declarados: Count | None = None

    @model_validator(mode="after")
    def completion_fields(self):
        both=self.total_declarado is not None and self.conformes_declarados is not None
        either=self.total_declarado is not None or self.conformes_declarados is not None
        if (self.acao=="concluir" and (not both or self.conformes_declarados>self.total_declarado)) or (self.acao!="concluir" and either):
            raise ValueError("Completion requires consistent declared counts exclusively")
        return self


def utilization(loaded,capacity):
    return round(loaded*100/capacity,2)


def order_load(order):
    return order["setup_seg"]+order["ciclo_seg"]*order["demanda"]


def shift_summary(shift,orders):
    active=[o for o in orders if o["status"]!="cancelada"]
    ordered=sorted(active,key=lambda o:(PRIORITY_ORDER[o["prioridade"]],o["prazo"],o["codigo"]))
    # Sorting is a suggested sequence only; no forecast of exact start times.
    load=sum(order_load(o) for o in active)
    capacity=shift["capacidade_seg"]
    return {"capacidade_seg":capacity,"carga_planejada_seg":load,"saldo_capacidade_seg":capacity-load,
            "ocupacao_pct":utilization(load,capacity),"ordens_programadas":len(active),
            "demanda_programada":sum(o["demanda"] for o in active),
            "conformes_declarados":sum(o["resultado"]["conformes"] for o in active if o["resultado"] is not None),
            "sequencia_sugerida":[o["codigo"] for o in ordered]}


def planning_metrics(db,reference):
    shifts={r["codigo"]:r for (raw,) in db.execute("SELECT registro FROM production_shifts LIMIT 201")
            for r in (json.loads(raw),)}
    if len(shifts)>MAX_SHIFTS:
        raise ValueError("Shift limit exceeded")
    counts=Counter()
    plan=completed=good=total=overdue=late_plan=0
    for (raw,) in db.execute("SELECT registro FROM production_orders LIMIT 501"):
        o=json.loads(raw)
        counts[o["status"]]+=1
        if sum(counts.values())>MAX_ORDERS:
            raise ValueError("Order limit exceeded")
        if o["status"]!="cancelada":
            plan+=o["demanda"]
        if o["status"] in ACTIVE:
            overdue+=o["prazo"]<reference
            late_plan+=shifts[o["turno"]]["data"]>o["prazo"]
        if o["status"]=="concluida":
            completed+=o["demanda"]
            good+=o["resultado"]["conformes"]
            total+=o["resultado"]["total"]
    return {"turnos_pcp":len(shifts),"ordens_producao":sum(counts.values()),
            "ordens_pcp_ativas":sum(counts[s] for s in ACTIVE),"ordens_pcp_concluidas":counts["concluida"],
            "ordens_pcp_canceladas":counts["cancelada"],"ordens_pcp_atrasadas":overdue,
            "ordens_pcp_programadas_apos_prazo":late_plan,"demanda_pcp_un":plan,
            "demanda_pcp_encerrada_un":completed,"producao_declarada_un":total,"conformes_pcp_un":good,
            "atendimento_demanda_encerrada_pct":round(good*100/completed,2) if completed else None}


class ProductionStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            app_id=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if app_id==APP_ID and version==1:
                if not {"production_shifts","production_orders","production_events"}<=tables:
                    raise sqlite3.DatabaseError("Invalid production schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new production database")
            db.execute("""CREATE TABLE production_shifts(codigo TEXT PRIMARY KEY,original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE production_orders(codigo TEXT PRIMARY KEY,turno TEXT NOT NULL,original TEXT NOT NULL,
                registro TEXT NOT NULL, FOREIGN KEY(turno) REFERENCES production_shifts(codigo))""")
            db.execute("""CREATE TABLE production_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,operacao_id TEXT UNIQUE NOT NULL,
                codigo TEXT NOT NULL,payload TEXT NOT NULL,resultado TEXT NOT NULL, FOREIGN KEY(codigo) REFERENCES production_orders(codigo))""")
            db.execute("CREATE INDEX production_shift_orders ON production_orders(turno)")
            db.execute("CREATE INDEX production_order_history ON production_events(codigo,sequencia)")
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
    def _shift(db,code):
        row=db.execute("SELECT registro FROM production_shifts WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise PlanningMissing("Shift not registered")
        return json.loads(row[0])

    @staticmethod
    def _order(db,code):
        row=db.execute("SELECT registro FROM production_orders WHERE codigo=?",(code,)).fetchone()
        if not row:
            raise PlanningMissing("Order not registered")
        return json.loads(row[0])

    @staticmethod
    def _orders(db,shift=None):
        rows=db.execute("SELECT registro FROM production_orders ORDER BY codigo") if shift is None else db.execute(
            "SELECT registro FROM production_orders WHERE turno=? ORDER BY codigo",(shift,))
        return [json.loads(r[0]) for r in rows]

    def create_shift(self,data):
        original=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT original,registro FROM production_shifts WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old[0]!=original:
                    raise PlanningConflict("Shift code immutable")
                return json.loads(old[1])
            shifts=[json.loads(raw) for (raw,) in db.execute("SELECT registro FROM production_shifts")]
            if len(shifts)>=MAX_SHIFTS:
                raise PlanningConflict("Shift limit")
            if any(s["equipamento"]==data.equipamento and s["data"]==data.data and
                   max(s["inicio_minuto"],data.inicio_minuto)<min(s["fim_minuto"],data.fim_minuto) for s in shifts):
                raise PlanningConflict("Overlapping machine shifts")
            record={**data.model_dump(mode="json"),"capacidade_seg":(data.fim_minuto-data.inicio_minuto-data.paradas_minutos)*60,
                    "criado_em":now()}
            saved=canonical(record)
            db.execute("INSERT INTO production_shifts VALUES (?,?,?)",(data.codigo,original,saved))
            return json.loads(saved)

    def create_order(self,data):
        original=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT original,registro FROM production_orders WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old[0]!=original:
                    raise PlanningConflict("Order code immutable")
                return json.loads(old[1])
            shift=self._shift(db,data.turno)
            if db.execute("SELECT count(*) FROM production_orders").fetchone()[0]>=MAX_ORDERS:
                raise PlanningConflict("Order limit")
            record={**data.model_dump(mode="json"),"status":"planejada","revisor_demo":None,"resultado":None,"criado_em":now()}
            orders=self._orders(db,data.turno)
            if order_load(record)>shift_summary(shift,orders)["saldo_capacidade_seg"]:
                raise PlanningConflict("Insufficient shift capacity")
            saved=canonical(record)
            db.execute("INSERT INTO production_orders VALUES (?,?,?,?)",(data.codigo,data.turno,original,saved))
            return json.loads(saved)

    def event(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT payload,resultado FROM production_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
            if old:
                if old[0]!=payload:
                    raise PlanningConflict("Operation ID conflict")
                return json.loads(old[1])
            o=self._order(db,data.codigo)
            state=o["status"]
            owner=data.ator_demo==o["responsavel_demo"]
            if state!=data.estado_esperado or state not in ACTIVE:
                raise PlanningConflict("State conflict")
            if data.acao=="aprovar" and state=="planejada" and not owner:
                o["status"]="aprovada_simulacao"
                o["revisor_demo"]=data.ator_demo
            elif data.acao=="iniciar" and state=="aprovada_simulacao" and owner:
                if any(r["status"]=="em_simulacao" for r in self._orders(db,o["turno"])):
                    raise PlanningConflict("Only one simulated order running per shift")
                o["status"]="em_simulacao"
            elif data.acao=="concluir" and state=="em_simulacao" and owner:
                if data.total_declarado>o["demanda"]:
                    raise PlanningConflict("Declared total exceeds demand")
                o["status"]="concluida"
                o["resultado"]={"total":data.total_declarado,"conformes":data.conformes_declarados,
                    "refugo":data.total_declarado-data.conformes_declarados,
                    "faltam_conformes":o["demanda"]-data.conformes_declarados,
                    "atendimento_pct":round(100*data.conformes_declarados/o["demanda"],2)}
            elif data.acao=="cancelar" and state in {"planejada","aprovada_simulacao"} and owner:
                o["status"]="cancelada"
            else:
                raise PlanningConflict("Action or declared role conflict")
            db.execute("UPDATE production_orders SET registro=? WHERE codigo=?",(canonical(o),o["codigo"]))
            event={**data.model_dump(mode="json"),"estado_novo":o["status"],"resultado":o["resultado"],"registrado_em":now()}
            cursor=db.execute("INSERT INTO production_events(operacao_id,codigo,payload,resultado) VALUES (?,?,?,?)",
                              (data.operacao_id,data.codigo,payload,canonical(event)))
            event["sequencia"]=cursor.lastrowid
            saved=canonical(event)
            db.execute("UPDATE production_events SET resultado=? WHERE sequencia=?",(saved,cursor.lastrowid))
            return json.loads(saved)

    def shifts(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return [{"turno":s,"resumo":shift_summary(s,self._orders(db,s["codigo"]))}
                    for (raw,) in db.execute("SELECT registro FROM production_shifts ORDER BY codigo") for s in (json.loads(raw),)]

    def detail(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            s=self._shift(db,code)
            orders=self._orders(db,code)
            return {"turno":s,"ordens":orders,"resumo":shift_summary(s,orders)}

    def readiness_context(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            s=self._shift(db,code)
            return s,[r for r in self._orders(db) if r["status"] in ACTIVE]

    def history(self,code,before=None,limit=50):
        if not 1<=limit<=100:
            raise ValueError("Invalid limit")
        with self.connection() as db:
            db.execute("BEGIN")
            self._order(db,code)
            rows=db.execute("SELECT resultado FROM production_events WHERE codigo=? AND sequencia<? ORDER BY sequencia DESC LIMIT ?",
                            (code,before if before is not None else 9223372036854775807,limit+1)).fetchall()
            events=[json.loads(r[0]) for r in rows[:limit]]
            return {"eventos":events,"proximo_cursor":events[-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return planning_metrics(db,reference)


def material_demand(orders):
    demand={}
    for o in orders:
        for m in o["materiais"]:
            entry=demand.setdefault(m["codigo"],{"quantidades_por_unidade":{}})
            units=entry["quantidades_por_unidade"]
            units[m["unidade"]]=units.get(m["unidade"],0)+m["quantidade_por_unidade"]*o["demanda"]
    return demand


def read_source(env,var,app_id,tables,fn):
    value=env.get(var)
    if not value:
        return {"status":"nao_configurada","dados":None}
    try:
        path=Path(value).resolve()
        for other in LEDGER_PATHS:
            if other!=var and env.get(other):
                p=Path(env[other]).resolve()
                if p==path or (p.exists() and path.exists() and p.samefile(path)):
                    return {"status":"colisao_de_caminho","dados":None}
        if not path.is_file():
            return {"status":"arquivo_ausente","dados":None}
        with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
            db.execute("PRAGMA query_only=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            deadline=time.monotonic()+2
            db.set_progress_handler(lambda:int(time.monotonic()>deadline),1000)
            db.execute("BEGIN")
            if db.execute("PRAGMA application_id").fetchone()[0]!=app_id or db.execute("PRAGMA user_version").fetchone()[0]!=1:
                raise ValueError("Invalid source identity")
            found={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if not tables<=found:
                raise ValueError("Invalid source schema")
            return {"status":"disponivel","dados":fn(db)}
    except (OSError,sqlite3.Error,ValueError,TypeError,KeyError,RuntimeError,OverflowError):
        return {"status":"indisponivel","dados":None}


def readiness(shift,orders,environ=None):
    env=os.environ if environ is None else environ
    demands=material_demand(orders)

    def stock(db):
        result=[]
        for code,d in sorted(demands.items()):
            units=d["quantidades_por_unidade"]
            row=db.execute("SELECT unidade,estoque_fisico,reservado FROM materials WHERE codigo=?",(code,)).fetchone()
            available=deficit=None
            if len(units)!=1 or (row and row[0] not in units):
                status="unidade_incompativel"
            elif row is None:
                status="nao_cadastrado"
            else:
                if not 0<=row[2]<=row[1]<=1_000_000:
                    raise ValueError("Invalid stock quantities")
                available=row[1]-row[2]
                deficit=max(0,next(iter(units.values()))-available)
                status="deficit" if deficit else "adequado"
            result.append({"codigo":code,"demanda_por_unidade":units,"disponivel":available,"falta":deficit,"situacao":status})
        return result

    def maintenance(db):
        machine=shift["equipamento"]
        exists=db.execute("SELECT 1 FROM assets WHERE codigo=?",(machine,)).fetchone() is not None
        if not exists:
            return {"equipamento_cadastrado":False,"preventivas_ate_turno":None,"duracao_estimada_minutos":None}
        count,minutes=db.execute("SELECT count(*),coalesce(sum(duracao_minutos),0) FROM preventive_plans WHERE equipamento=? AND proximo_vencimento<=?",
                                 (machine,shift["data"])).fetchone()
        return {"equipamento_cadastrado":True,"preventivas_ate_turno":count,"duracao_estimada_minutos":minutes}

    return {"materiais":read_source(env,"QUALITYRPA_INVENTORY_PATH",INVENTORY_ID,{"materials","movements"},stock),
            "manutencao":read_source(env,"QUALITYRPA_ASSETS_PATH",ASSET_ID,{"assets","preventive_plans","completions"},maintenance),
            "escopo_materiais":"demanda bruta de todas as ordens ativas em todos os turnos; sem alocacao ou reserva",
            "escopo_manutencao":"preventivas com vencimento ate a data do turno; sem inferir choque de horario ou liberar maquina",
            "leitura_atomica_global":False,"estoque_movimentado":False,"capacidade_recalculada_por_pcm":False,
            "dados_verificados":False,"acao_autorizada":False}
