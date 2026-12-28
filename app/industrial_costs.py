"""IND16: synthetic industrial cost estimates, not accounting or financial posting."""
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal, Union

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Simulation, OperationID
from app.production_planning import APP_ID as PCP_ID, read_source
from app.work_orders import APP_ID as OS_ID
from app.nonconformities import APP_ID as NC_ID
from app.lean import APP_ID as LEAN_ID, Waste
from app.assets import APP_ID as ASSET_ID

APP_ID = 0x5152504D
MAX_CENTERS, MAX_STUDIES = 100, 400
Money = Annotated[int,Field(ge=0,le=1_000_000_000)]
Investment = Annotated[int,Field(ge=1,le=1_000_000_000)]
Quantity = Annotated[int,Field(ge=0,le=1_000_000)]
PositiveQuantity = Annotated[int,Field(ge=1,le=1_000_000)]
Category = Literal["producao","manutencao","qualidade","melhoria","geral"]
Kind = Literal["producao","manutencao","copq","desperdicio","custo_hora","roi"]
State = Literal["rascunho","em_revisao","revisado","rejeitado","cancelado"]
ACTIVE = {"rascunho","em_revisao"}
COMPATIBLE = {"producao":{"producao","geral"},"manutencao":{"manutencao","geral"},"copq":{"qualidade","geral"},
              "desperdicio":{"qualidade","producao","melhoria","geral"},"custo_hora":{"producao","manutencao","geral"},
              "roi":{"melhoria","geral"}}


class CostConflict(ValueError):
    pass


class CostMissing(ValueError):
    pass


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)


def rounded_ratio(numerator,denominator):
    """Exact integer half-away-from-zero; no binary float in monetary estimates."""
    if denominator<=0:
        raise ValueError("Positive denominator required")
    value=(abs(numerator)*2+denominator)//(2*denominator)
    return -value if numerator<0 else value


def ratio_2(numerator,denominator):
    return rounded_ratio(numerator*100,denominator)/100 if denominator else None


def hourly_cost(minutes,rate):
    return rounded_ratio(minutes*rate,60)


class Center(Simulation):
    codigo: Code
    categoria: Category


class StudyBase(Simulation):
    codigo: Code
    centro: Code
    responsavel_demo: Code
    data_referencia: DateText
    prazo_revisao: DateText
    referencia_demo: Code | None = None

    @field_validator("data_referencia","prazo_revisao")
    @classmethod
    def date(cls,v):
        return checked_date(v)

    @model_validator(mode="after")
    def deadline(self):
        if self.prazo_revisao<self.data_referencia:
            raise ValueError("Review deadline precedes reference")
        return self


class Production(StudyBase):
    tipo: Literal["producao"]
    unidades_totais: PositiveQuantity
    unidades_conformes: Quantity
    maquina_min: PositiveQuantity
    taxa_maquina_centavos_h: Money
    materiais_centavos: Money
    mao_obra_centavos: Money
    indiretos_centavos: Money

    @model_validator(mode="after")
    def count_consistency(self):
        if self.unidades_conformes>self.unidades_totais:
            raise ValueError("Conforming count exceeds total")
        return self


class Maintenance(StudyBase):
    tipo: Literal["manutencao"]
    mao_obra_min: Quantity
    taxa_mao_obra_centavos_h: Money
    pecas_centavos: Money
    servicos_centavos: Money
    outros_centavos: Money
    parada_min: Quantity
    taxa_oportunidade_centavos_h: Money


class COPQ(StudyBase):
    tipo: Literal["copq"]
    refugo_un: Quantity
    custo_refugo_un_centavos: Money
    retrabalho_min: Quantity
    taxa_retrabalho_centavos_h: Money
    materiais_retrabalho_centavos: Money
    falhas_externas_centavos: Money
    outros_centavos: Money


class WasteCost(StudyBase):
    tipo: Literal["desperdicio"]
    desperdicio: Waste
    unidade: Literal["unidades","minutos","metros","kg","ocorrencias"]
    quantidade: Quantity
    custo_unitario_centavos: Money


class MachineHour(StudyBase):
    tipo: Literal["custo_hora"]
    fixos_anuais_centavos: Money
    horas_produtivas_ano: Annotated[int,Field(ge=1,le=8760)]
    variaveis_centavos_h: Money


class ROI(StudyBase):
    tipo: Literal["roi"]
    investimento_centavos: Investment
    custo_mensal_atual_centavos: Money
    custo_mensal_proposto_centavos: Money
    horizonte_meses: Annotated[int,Field(ge=1,le=60)]


Study = Annotated[Union[Production,Maintenance,COPQ,WasteCost,MachineHour,ROI],Field(discriminator="tipo")]


class Event(Simulation):
    codigo: Code
    operacao_id: OperationID
    estado_esperado: State
    acao: Literal["submeter","aprovar","rejeitar","cancelar"]
    ator_demo: Code
    evidencia_demo: Code


def analyze(d):
    if isinstance(d,Production):
        machine=hourly_cost(d.maquina_min,d.taxa_maquina_centavos_h)
        total=machine+d.materiais_centavos+d.mao_obra_centavos+d.indiretos_centavos
        return {"maquina_centavos":machine,"materiais_centavos":d.materiais_centavos,"mao_obra_centavos":d.mao_obra_centavos,
                "indiretos_centavos":d.indiretos_centavos,"custo_total_estimado_centavos":total,
                "custo_por_unidade_total_centavos":rounded_ratio(total,d.unidades_totais),
                "custo_por_unidade_conforme_centavos":rounded_ratio(total,d.unidades_conformes) if d.unidades_conformes else None,
                "unidades_conformes_h":ratio_2(d.unidades_conformes*60,d.maquina_min),
                "nao_conformes_un":d.unidades_totais-d.unidades_conformes,
                "qualidade_pct":ratio_2(d.unidades_conformes*100,d.unidades_totais)}
    if isinstance(d,Maintenance):
        labor=hourly_cost(d.mao_obra_min,d.taxa_mao_obra_centavos_h)
        direct=labor+d.pecas_centavos+d.servicos_centavos+d.outros_centavos
        opportunity=hourly_cost(d.parada_min,d.taxa_oportunidade_centavos_h)
        return {"mao_obra_centavos":labor,"pecas_centavos":d.pecas_centavos,"servicos_centavos":d.servicos_centavos,
                "outros_centavos":d.outros_centavos,"custo_direto_estimado_centavos":direct,
                "oportunidade_parada_estimativa_centavos":opportunity}
    if isinstance(d,COPQ):
        scrap=d.refugo_un*d.custo_refugo_un_centavos
        rework=hourly_cost(d.retrabalho_min,d.taxa_retrabalho_centavos_h)+d.materiais_retrabalho_centavos
        return {"refugo_centavos":scrap,"retrabalho_centavos":rework,"falhas_externas_centavos":d.falhas_externas_centavos,
                "outros_centavos":d.outros_centavos,"copq_estimado_centavos":scrap+rework+d.falhas_externas_centavos+d.outros_centavos}
    if isinstance(d,WasteCost):
        return {"custo_desperdicio_estimado_centavos":d.quantidade*d.custo_unitario_centavos}
    if isinstance(d,MachineHour):
        fixed=rounded_ratio(d.fixos_anuais_centavos,d.horas_produtivas_ano)
        return {"fixos_centavos_h":fixed,"variaveis_centavos_h":d.variaveis_centavos_h,
                "custo_hora_estimado_centavos":fixed+d.variaveis_centavos_h}
    if isinstance(d,ROI):
        monthly=d.custo_mensal_atual_centavos-d.custo_mensal_proposto_centavos
        savings=monthly*d.horizonte_meses
        net=savings-d.investimento_centavos
        return {"economia_mensal_estimada_centavos":monthly,"economia_horizonte_estimada_centavos":savings,
                "beneficio_liquido_estimado_centavos":net,"roi_simples_pct":ratio_2(net*100,d.investimento_centavos),
                "payback_simples_meses":ratio_2(d.investimento_centavos,monthly) if monthly>0 else None,
                "retorno_no_horizonte":net>=0}
    raise ValueError("Unknown cost study")


def cost_metrics(db,reference):
    counts=Counter()
    kinds=Counter()
    late=positive_roi=reviewed_roi=0
    for (raw,) in db.execute("SELECT registro FROM cost_studies LIMIT 401"):
        r=json.loads(raw)
        counts[r["status"]]+=1
        kinds[r["tipo"]]+=1
        if sum(counts.values())>MAX_STUDIES:
            raise ValueError("Cost study limit exceeded")
        late+=r["status"] in ACTIVE and r["prazo_revisao"]<reference
        if r["tipo"]=="roi" and r["status"]=="revisado":
            reviewed_roi+=1
            positive_roi+=r["analise"]["beneficio_liquido_estimado_centavos"]>0
    # Studies can overlap; never sum monetary values across scenarios or dates.
    return {"centros_custos":db.execute("SELECT count(*) FROM cost_centers").fetchone()[0],
            "estudos_custos":sum(counts.values()),"custos_rascunhos":counts["rascunho"],
            "custos_em_revisao":counts["em_revisao"],"custos_revisados":counts["revisado"],
            "custos_rejeitados":counts["rejeitado"],"custos_cancelados":counts["cancelado"],"custos_atrasados":late,
            "estudos_custo_producao":kinds["producao"],"estudos_custo_manutencao":kinds["manutencao"],
            "estudos_copq":kinds["copq"],"estudos_custo_desperdicio":kinds["desperdicio"],
            "estudos_custo_hora":kinds["custo_hora"],"estudos_roi":kinds["roi"],"roi_revisados":reviewed_roi,
            "roi_revisados_positivos":positive_roi,
            "roi_revisados_positivos_pct":ratio_2(positive_roi*100,reviewed_roi)}


class CostStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            identity=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity==APP_ID and version==1:
                if not {"cost_centers","cost_studies","cost_events"}<=tables:
                    raise sqlite3.DatabaseError("Invalid cost schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new cost database")
            db.execute("CREATE TABLE cost_centers(codigo TEXT PRIMARY KEY,original TEXT NOT NULL,registro TEXT NOT NULL)")
            db.execute("""CREATE TABLE cost_studies(codigo TEXT PRIMARY KEY,centro TEXT NOT NULL REFERENCES cost_centers(codigo),
                original TEXT NOT NULL,registro TEXT NOT NULL)""")
            db.execute("""CREATE TABLE cost_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT UNIQUE NOT NULL,codigo TEXT NOT NULL REFERENCES cost_studies(codigo),
                payload TEXT NOT NULL,resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX cost_history ON cost_events(codigo,sequencia)")
            db.execute("CREATE INDEX cost_center_studies ON cost_studies(centro)")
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
    def _get(db,table,code):
        r=db.execute(f"SELECT registro FROM {table} WHERE codigo=?",(code,)).fetchone()
        if not r:
            raise CostMissing("Record not registered")
        return json.loads(r[0])

    @staticmethod
    def _existing(db,table,code,original):
        r=db.execute(f"SELECT original,registro FROM {table} WHERE codigo=?",(code,)).fetchone()
        if r:
            if r[0]!=original:
                raise CostConflict("Code immutable")
            return json.loads(r[1])
        return None

    def center(self,d):
        original=canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior=self._existing(db,"cost_centers",d.codigo,original)
            if prior:
                return prior
            if db.execute("SELECT count(*) FROM cost_centers").fetchone()[0]>=MAX_CENTERS:
                raise CostConflict("Center limit")
            result={**d.model_dump(mode="json"),"criado_em":now()}
            db.execute("INSERT INTO cost_centers VALUES(?,?,?)",(d.codigo,original,canonical(result)))
            return result

    def create(self,d):
        original=canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior=self._existing(db,"cost_studies",d.codigo,original)
            if prior:
                return prior
            center=self._get(db,"cost_centers",d.centro)
            if center["categoria"] not in COMPATIBLE[d.tipo]:
                raise CostConflict("Cost center category conflict")
            if db.execute("SELECT count(*) FROM cost_studies").fetchone()[0]>=MAX_STUDIES:
                raise CostConflict("Study limit")
            result={**d.model_dump(mode="json"),"analise":analyze(d),"status":"rascunho",
                    "revisor_demo":None,"criado_em":now(),"moeda":"BRL","estimativa_declarada":True}
            saved=canonical(result)
            db.execute("INSERT INTO cost_studies VALUES(?,?,?,?)",(d.codigo,d.centro,original,saved))
            return json.loads(saved)

    def event(self,d):
        payload=canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior=db.execute("SELECT payload,resultado FROM cost_events WHERE operacao_id=?",(d.operacao_id,)).fetchone()
            if prior:
                if prior[0]!=payload:
                    raise CostConflict("Operation ID conflict")
                return json.loads(prior[1])
            r=self._get(db,"cost_studies",d.codigo)
            state=r["status"]
            owner=d.ator_demo==r["responsavel_demo"]
            if state!=d.estado_esperado:
                raise CostConflict("State conflict")
            if state=="rascunho" and owner and d.acao in {"submeter","cancelar"}:
                r["status"]="em_revisao" if d.acao=="submeter" else "cancelado"
            elif state=="em_revisao" and not owner and d.acao in {"aprovar","rejeitar"}:
                r["status"]="revisado" if d.acao=="aprovar" else "rejeitado"
                r["revisor_demo"]=d.ator_demo
            else:
                raise CostConflict("Action or declared actor conflict")
            db.execute("UPDATE cost_studies SET registro=? WHERE codigo=?",(canonical(r),d.codigo))
            e={**d.model_dump(mode="json"),"estado_novo":r["status"],"registrado_em":now()}
            cursor=db.execute("INSERT INTO cost_events(operacao_id,codigo,payload,resultado) VALUES(?,?,?,?)",
                (d.operacao_id,d.codigo,payload,canonical(e)))
            e["sequencia"]=cursor.lastrowid
            saved=canonical(e)
            db.execute("UPDATE cost_events SET resultado=? WHERE sequencia=?",(saved,cursor.lastrowid))
            return json.loads(saved)

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"centros":[json.loads(r[0]) for r in db.execute("SELECT registro FROM cost_centers ORDER BY codigo")],
                    "estudos":[json.loads(r[0]) for r in db.execute("SELECT registro FROM cost_studies ORDER BY codigo")]}

    def detail(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"estudo":self._get(db,"cost_studies",code),"eventos":[json.loads(r[0]) for r in
                    db.execute("SELECT resultado FROM cost_events WHERE codigo=? ORDER BY sequencia",(code,))]}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return cost_metrics(db,reference)


def context(kind,code,environ=None):
    """Reference only; no prices copied or accounting entries produced."""
    env=os.environ if environ is None else environ

    def pcp(db):
        row=db.execute("SELECT registro FROM production_orders WHERE codigo=?",(code,)).fetchone()
        if not row:
            return {"encontrado":False}
        r=json.loads(row[0])
        return {"encontrado":True,"situacao":r["status"],"demanda":r["demanda"],"ciclo_seg":r["ciclo_seg"],
                "setup_seg":r["setup_seg"],"total_declarado":r["resultado"]["total"] if r["resultado"] else None,
                "conformes_declarados":r["resultado"]["conformes"] if r["resultado"] else None}

    def os_order(db):
        row=db.execute("SELECT tipo,status,duracao_minutos FROM orders WHERE codigo=?",(code,)).fetchone()
        return {"encontrado":True,"tipo":row[0],"situacao":row[1],"duracao_planejada_min":row[2]} if row else {"encontrado":False}

    def nc(db):
        row=db.execute("SELECT status,amostra_inicial,nao_conformes_inicial FROM nc_records WHERE codigo=?",(code,)).fetchone()
        return {"encontrado":True,"situacao":row[0],"amostra_inicial":row[1],"nao_conformes_inicial":row[2]} if row else {"encontrado":False}

    def lean(db):
        row=db.execute("SELECT registro FROM lean_studies WHERE codigo=?",(code,)).fetchone()
        if not row:
            return {"encontrado":False}
        r=json.loads(row[0])
        return {"encontrado":True,"tipo":r["tipo"],"situacao":r["status"],"meta_atingida_declarada":r["meta_atingida"]}

    def asset(db):
        row=db.execute("SELECT categoria,criticidade FROM assets WHERE codigo=?",(code,)).fetchone()
        return {"encontrado":True,"categoria":row[0],"criticidade":row[1]} if row else {"encontrado":False}

    mapping={"producao":("QUALITYRPA_PRODUCTION_PLAN_PATH",PCP_ID,{"production_orders","production_shifts","production_events"},pcp),
             "manutencao":("QUALITYRPA_WORK_ORDERS_PATH",OS_ID,{"orders","order_events"},os_order),
             "copq":("QUALITYRPA_NC_PATH",NC_ID,{"nc_records","nc_events"},nc),
             "desperdicio":("QUALITYRPA_LEAN_PATH",LEAN_ID,{"lean_studies","lean_events"},lean),
             "roi":("QUALITYRPA_LEAN_PATH",LEAN_ID,{"lean_studies","lean_events"},lean),
             "custo_hora":("QUALITYRPA_ASSETS_PATH",ASSET_ID,{"assets","preventive_plans","completions"},asset)}
    variable,identity,tables,fn=mapping[kind]
    return {"referencia":read_source(env,variable,identity,tables,fn),"tipo":kind,"codigo_demo":code,
            "referencia_verificada_operacionalmente":False,"custos_importados":False,
            "escopo":"contexto declarado somente leitura; sem precificacao automatica"}
