"""IND12: versioned synthetic SIPOC and linear value-stream comparisons."""
import json
import sqlite3
from contextlib import closing, contextmanager
from fractions import Fraction
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, model_validator
from app.inventory import Code, now
from app.quality_audits import Simulation, Strict, OperationID

APP_ID = 0x51525049
MAX_PROCESSES, MAX_REVISIONS, MAX_STEPS = 100, 10, 20
Revision = Annotated[int, Field(ge=1, le=MAX_REVISIONS)]
Seconds = Annotated[int, Field(ge=1, le=86400)]
State = Literal["rascunho","em_revisao","aprovado","rejeitado","substituido"]


class ProcessConflict(ValueError):
    pass


class ProcessMissing(ValueError):
    pass


def canonical(value):
    return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True)


class SIPOC(Strict):
    fornecedores: Annotated[list[Code],Field(min_length=1,max_length=8)]
    entradas: Annotated[list[Code],Field(min_length=1,max_length=8)]
    saidas: Annotated[list[Code],Field(min_length=1,max_length=8)]
    clientes: Annotated[list[Code],Field(min_length=1,max_length=8)]

    @model_validator(mode="after")
    def unique_items(self):
        for group in (self.fornecedores,self.entradas,self.saidas,self.clientes):
            if len(set(group))!=len(group):
                raise ValueError("Duplicate SIPOC codes")
        return self


class Step(Strict):
    codigo: Code
    responsavel_demo: Code
    ciclo_seg: Seconds
    espera_seg: Annotated[int,Field(ge=0,le=604800)]
    postos_paralelos: Annotated[int,Field(ge=1,le=20)]
    agrega_valor: bool


class Design(Simulation):
    codigo: Code
    revisao: Revision
    setor: Code
    responsavel_demo: Code
    sipoc: SIPOC
    tempo_liquido_turno_seg: Annotated[int,Field(ge=1,le=86400)]
    demanda_turno: Annotated[int,Field(ge=1,le=1000000)]
    as_is: Annotated[list[Step],Field(min_length=1,max_length=MAX_STEPS)]
    to_be: Annotated[list[Step],Field(min_length=1,max_length=MAX_STEPS)]

    @model_validator(mode="after")
    def unique_steps(self):
        for flow in (self.as_is,self.to_be):
            if len({s.codigo for s in flow})!=len(flow):
                raise ValueError("Duplicate step in flow")
        return self


class Decision(Simulation):
    operacao_id: OperationID
    codigo: Code
    revisao: Revision
    estado_esperado: State
    acao: Literal["enviar_revisao","aprovar","rejeitar"]
    ator_demo: Code
    evidencia_demo: Code


def rounded(x):
    return round(float(x),4)


def flow_metrics(steps,shift,demand):
    # Single unit through a serial flow; parallel identical independent stations
    # change throughput, not the unit's own cycle time. No batch/OEE/variability.
    takt=Fraction(shift,demand)
    eff=[Fraction(s.ciclo_seg,s.postos_paralelos) for s in steps]
    max_cycle=max(eff)
    capacity=Fraction(shift,1)/max_cycle
    work=sum(s.ciclo_seg for s in steps)
    wait=sum(s.espera_seg for s in steps)
    lead=work+wait
    va=sum(s.ciclo_seg for s in steps if s.agrega_valor)
    return {"lead_time_seg":lead,"processamento_seg":work,"espera_seg":wait,
            "valor_agregado_seg":va,"eficiencia_fluxo_pct":rounded(Fraction(100*va,lead)),
            "takt_seg":rounded(takt),"capacidade_teorica_turno_un":capacity.numerator//capacity.denominator,
            "demanda_atendida":max_cycle<=takt,"restricoes":[s.codigo for s,c in zip(steps,eff) if c==max_cycle],
            "etapas":[{"codigo":s.codigo,"ciclo_efetivo_seg":rounded(c),
                       "acima_takt":c>takt} for s,c in zip(steps,eff)]}


def analyze(design):
    current,future=(flow_metrics(flow,design.tempo_liquido_turno_seg,design.demanda_turno)
                    for flow in (design.as_is,design.to_be))
    delta=current["lead_time_seg"]-future["lead_time_seg"]
    return {"as_is":current,"to_be":future,
            "reducao_lead_time_seg":delta,
            "reducao_lead_time_pct":rounded(Fraction(100*delta,current["lead_time_seg"])),
            "variacao_capacidade_turno_un":future["capacidade_teorica_turno_un"]-current["capacidade_teorica_turno_un"],
            "hipoteses":"fluxo serial unitario, postos paralelos identicos, demanda e tempo constantes; sem variabilidade, lotes ou perdas",
            "medicao_verificada":False,"ganho_financeiro_real":False}


def engineering_metrics(db):
    states={s:0 for s in ("rascunho","em_revisao","aprovado","rejeitado","substituido")}
    active_shortfall=0
    for (raw,) in db.execute("SELECT registro FROM engineering_revisions LIMIT 1001"):
        item=json.loads(raw)
        states[item["status"]]+=1
        if sum(states.values())>MAX_PROCESSES*MAX_REVISIONS:
            raise ValueError("Revision limit exceeded")
        if item["status"]=="aprovado" and item["analise"]["to_be"]["demanda_atendida"] is False:
            active_shortfall+=1
    processes=db.execute("SELECT count(DISTINCT codigo) FROM engineering_revisions").fetchone()[0]
    if processes>MAX_PROCESSES:
        raise ValueError("Process limit exceeded")
    return {"mapas_processos":processes,"revisoes":sum(states.values()),
            "mapas_rascunho":states["rascunho"],"mapas_em_revisao":states["em_revisao"],
            "mapas_aprovados":states["aprovado"],"mapas_rejeitados":states["rejeitado"],
            "mapas_substituidos":states["substituido"],"mapas_com_deficit_capacidade":active_shortfall}


class EngineeringStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            app_id=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if app_id==APP_ID and version==1:
                if not {"engineering_revisions","engineering_events"}<=tables:
                    raise sqlite3.DatabaseError("Invalid engineering schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new engineering database")
            db.execute("""CREATE TABLE engineering_revisions(codigo TEXT NOT NULL,revisao INTEGER NOT NULL,
                original TEXT NOT NULL,registro TEXT NOT NULL, PRIMARY KEY(codigo,revisao))""")
            db.execute("""CREATE TABLE engineering_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT NOT NULL UNIQUE,codigo TEXT NOT NULL,revisao INTEGER NOT NULL,
                payload TEXT NOT NULL,resultado TEXT NOT NULL,
                FOREIGN KEY(codigo,revisao) REFERENCES engineering_revisions(codigo,revisao))""")
            db.execute("CREATE INDEX engineering_history ON engineering_events(codigo,sequencia)")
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
    def _revision(db,codigo,revisao):
        row=db.execute("SELECT registro FROM engineering_revisions WHERE codigo=? AND revisao=?",(codigo,revisao)).fetchone()
        if not row:
            raise ProcessMissing("Map not found")
        return json.loads(row[0])

    def create(self,design):
        original=canonical(design.model_dump(mode="json"))
        with self.transaction() as db:
            existing=db.execute("SELECT original,registro FROM engineering_revisions WHERE codigo=? AND revisao=?",
                                (design.codigo,design.revisao)).fetchone()
            if existing:
                if existing[0]!=original:
                    raise ProcessConflict("Revision content immutable")
                return json.loads(existing[1])
            rows=[json.loads(r[0]) for r in db.execute(
                "SELECT registro FROM engineering_revisions WHERE codigo=? ORDER BY revisao",(design.codigo,))]
            if design.revisao!=len(rows)+1 or any(r["status"] in {"rascunho","em_revisao"} for r in rows):
                raise ProcessConflict("Only sequential revisions without pending review")
            if rows and (rows[0]["responsavel_demo"]!=design.responsavel_demo or rows[0]["setor"]!=design.setor):
                raise ProcessConflict("Process owner and sector immutable")
            if not rows and db.execute("SELECT count(DISTINCT codigo) FROM engineering_revisions").fetchone()[0]>=MAX_PROCESSES:
                raise ProcessConflict("Process limit")
            record={**design.model_dump(mode="json"),"analise":analyze(design),"status":"rascunho",
                    "revisor_demo":None,"criado_em":now()}
            saved=canonical(record)
            db.execute("INSERT INTO engineering_revisions VALUES (?,?,?,?)",(design.codigo,design.revisao,original,saved))
            return json.loads(saved)

    def decision(self,d):
        payload=canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            old=db.execute("SELECT payload,resultado FROM engineering_events WHERE operacao_id=?",(d.operacao_id,)).fetchone()
            if old:
                if old[0]!=payload:
                    raise ProcessConflict("Operation ID conflict")
                return json.loads(old[1])
            r=self._revision(db,d.codigo,d.revisao)
            state=r["status"]
            if state!=d.estado_esperado:
                raise ProcessConflict("State conflict")
            owners={r["responsavel_demo"]}|{s["responsavel_demo"] for flow in (r["as_is"],r["to_be"]) for s in flow}
            replaced=None
            if d.acao=="enviar_revisao" and state=="rascunho" and d.ator_demo==r["responsavel_demo"]:
                r["status"]="em_revisao"
            elif d.acao in {"aprovar","rejeitar"} and state=="em_revisao" and d.ator_demo not in owners:
                r["status"]="aprovado" if d.acao=="aprovar" else "rejeitado"
                r["revisor_demo"]=d.ator_demo
                if d.acao=="aprovar":
                    for (raw,) in db.execute("SELECT registro FROM engineering_revisions WHERE codigo=?",(d.codigo,)).fetchall():
                        prior=json.loads(raw)
                        if prior["status"]=="aprovado":
                            if replaced is not None:
                                raise sqlite3.DatabaseError("Multiple active revisions")
                            replaced=prior["revisao"]
                            prior["status"]="substituido"
                            db.execute("UPDATE engineering_revisions SET registro=? WHERE codigo=? AND revisao=?",
                                       (canonical(prior),d.codigo,replaced))
            else:
                raise ProcessConflict("Action or declared role conflict")
            db.execute("UPDATE engineering_revisions SET registro=? WHERE codigo=? AND revisao=?",
                       (canonical(r),d.codigo,d.revisao))
            result={**d.model_dump(mode="json"),"estado_novo":r["status"],"revisao_substituida":replaced,
                    "registrado_em":now()}
            cursor=db.execute("INSERT INTO engineering_events(operacao_id,codigo,revisao,payload,resultado) VALUES (?,?,?,?,?)",
                              (d.operacao_id,d.codigo,d.revisao,payload,canonical(result)))
            result["sequencia"]=cursor.lastrowid
            saved=canonical(result)
            db.execute("UPDATE engineering_events SET resultado=? WHERE sequencia=?",(saved,cursor.lastrowid))
            return json.loads(saved)

    def detail(self,codigo,revisao):
        with self.connection() as db:
            return self._revision(db,codigo,revisao)

    def list(self):
        with self.connection() as db:
            return [{k:item[k] for k in ("codigo","revisao","setor","status","criado_em")}
                    for (raw,) in db.execute("SELECT registro FROM engineering_revisions ORDER BY codigo,revisao DESC")
                    for item in (json.loads(raw),)]

    def history(self,codigo,before=None,limit=50):
        if not 1<=limit<=100:
            raise ValueError("Invalid limit")
        with self.connection() as db:
            db.execute("BEGIN")
            if not db.execute("SELECT 1 FROM engineering_revisions WHERE codigo=?",(codigo,)).fetchone():
                raise ProcessMissing("Map not found")
            rows=db.execute("SELECT resultado FROM engineering_events WHERE codigo=? AND sequencia<? ORDER BY sequencia DESC LIMIT ?",
                            (codigo,before if before is not None else 9223372036854775807,limit+1)).fetchall()
            results=[json.loads(r[0]) for r in rows[:limit]]
            return {"eventos":results,"proximo_cursor":results[-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return engineering_metrics(db)
