"""IND19: declared resource efficiency scenarios, not environmental certification."""
import json
import os
import sqlite3
from collections import Counter
from contextlib import closing, contextmanager
from datetime import date
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Simulation, OperationID
from app.industrial_costs import rounded_ratio, context as industrial_context, APP_ID as COST_ID
from app.production_planning import read_source

APP_ID = 0x51525050
TABLES = {"resource_studies", "resource_events"}
MAX_STUDIES = 400
State = Literal["rascunho", "em_revisao", "revisado", "rejeitado", "cancelado"]
ContextKind = Literal["producao", "manutencao", "equipamento", "custos"]
Quantity = Annotated[int, Field(ge=0, le=1_000_000_000)]
Units = Annotated[int, Field(ge=0, le=1_000_000)]
Factor = Annotated[int, Field(ge=0, le=100_000)]
Target = Annotated[int, Field(ge=0, le=100)]


class ResourceConflict(ValueError):
    pass


class ResourceMissing(ValueError):
    pass


def canonical(value):
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def ratio(numerator, denominator):
    return rounded_ratio(numerator * 1000, denominator) / 1000 if denominator else None


class Study(Simulation):
    codigo: Code
    setor_demo: Code
    equipamento_demo: Code
    produto_demo: Code
    responsavel_demo: Code
    inicio: DateText
    fim: DateText
    prazo_revisao: DateText
    energia_wh: Quantity
    agua_l: Quantity
    residuos_g: Quantity
    residuos_valorizados_g: Quantity
    unidades: Units
    inicio_base: DateText | None = None
    fim_base: DateText | None = None
    energia_base_wh: Quantity | None = None
    agua_base_l: Quantity | None = None
    residuos_base_g: Quantity | None = None
    unidades_base: Units | None = None
    meta_energia_pct: Target | None = None
    meta_agua_pct: Target | None = None
    meta_residuos_pct: Target | None = None
    fator_energia_gco2e_kwh: Factor | None = None
    fonte_fator_demo: Code | None = None
    tarifa_energia_centavos_kwh: Factor | None = None
    tarifa_agua_centavos_m3: Factor | None = None

    @field_validator("inicio", "fim", "prazo_revisao", "inicio_base", "fim_base")
    @classmethod
    def valid_date(cls, v):
        return checked_date(v) if v is not None else None

    @model_validator(mode="after")
    def consistent(self):
        if not self.inicio <= self.fim <= self.prazo_revisao:
            raise ValueError("Invalid period or review deadline")
        if self.residuos_valorizados_g > self.residuos_g:
            raise ValueError("Recovered waste exceeds generated waste")
        base = (self.inicio_base, self.fim_base, self.energia_base_wh, self.agua_base_l,
                self.residuos_base_g, self.unidades_base)
        targets = ((self.meta_energia_pct, self.energia_base_wh),
                   (self.meta_agua_pct, self.agua_base_l), (self.meta_residuos_pct, self.residuos_base_g))
        if any(x is not None for x in base):
            if any(x is None for x in base):
                raise ValueError("Complete baseline required")
            if not self.inicio_base <= self.fim_base < self.inicio:
                raise ValueError("Baseline must precede current period")
            if (date.fromisoformat(self.fim_base)-date.fromisoformat(self.inicio_base) !=
                date.fromisoformat(self.fim)-date.fromisoformat(self.inicio)):
                raise ValueError("Periods must have equal duration")
        for target, baseline in targets:
            if target is not None and (not baseline or not self.unidades or not self.unidades_base):
                raise ValueError("Targets require positive baseline intensity and production")
        if (self.fator_energia_gco2e_kwh is None) != (self.fonte_fator_demo is None):
            raise ValueError("Factor and declared source must be paired")
        return self


class Event(Simulation):
    codigo: Code
    operacao_id: OperationID
    estado_esperado: State
    acao: Literal["submeter", "aprovar", "rejeitar", "cancelar"]
    ator_demo: Code
    evidencia_demo: Code
    data_evento: DateText

    @field_validator("data_evento")
    @classmethod
    def valid_date(cls, v):
        return checked_date(v)


def analyze(d):
    result = {
        "energia_kwh": d.energia_wh / 1000,
        "agua_m3": d.agua_l / 1000,
        "residuos_kg": d.residuos_g / 1000,
        "residuos_valorizados_kg": d.residuos_valorizados_g / 1000,
        "residuos_nao_valorizados_kg": (d.residuos_g - d.residuos_valorizados_g) / 1000,
        "valorizacao_pct": ratio(d.residuos_valorizados_g * 100, d.residuos_g),
        "emissoes_energia_estimadas_kgco2e": ratio(d.energia_wh * d.fator_energia_gco2e_kwh, 1_000_000) if d.fator_energia_gco2e_kwh is not None else None,
        "custo_energia_estimado_centavos": rounded_ratio(d.energia_wh * d.tarifa_energia_centavos_kwh, 1000) if d.tarifa_energia_centavos_kwh is not None else None,
        "custo_agua_estimado_centavos": rounded_ratio(d.agua_l * d.tarifa_agua_centavos_m3, 1000) if d.tarifa_agua_centavos_m3 is not None else None,
    }
    # Exact cross products determine target attainment (never rounded display values).
    for kind, current, base, scale, target in (
        ("energia", d.energia_wh, d.energia_base_wh, 1000, d.meta_energia_pct),
        ("agua", d.agua_l, d.agua_base_l, 1, d.meta_agua_pct),
        ("residuos", d.residuos_g, d.residuos_base_g, 1000, d.meta_residuos_pct),
    ):
        result[kind + "_intensidade"] = ratio(current, d.unidades * scale)
        result[kind + "_intensidade_base"] = ratio(base, d.unidades_base * scale) if base is not None and d.unidades_base else None
        reduction = goal = None
        if base and d.unidades and d.unidades_base:
            denominator = base * d.unidades
            difference = denominator - current * d.unidades_base
            reduction = ratio(difference * 100, denominator)
            if target is not None:
                goal = difference * 100 >= target * denominator
        result[kind + "_reducao_intensidade_pct"] = reduction
        result[kind + "_meta_atingida"] = goal
    return result


def records(db):
    result = [json.loads(raw) for raw, in db.execute("SELECT registro FROM resource_studies ORDER BY codigo LIMIT ?", (MAX_STUDIES+1,))]
    if len(result) > MAX_STUDIES:
        raise ValueError("Resource study limit exceeded")
    return result


def resource_metrics(db, reference):
    counts = Counter()
    late = goals = reached = factors = 0
    for r in records(db):
        counts[r["status"]] += 1
        late += r["status"] in {"rascunho", "em_revisao"} and r["prazo_revisao"] < reference
        if r["status"] == "revisado":
            factors += r["fator_energia_gco2e_kwh"] is not None
            for kind in ("energia", "agua", "residuos"):
                g = r["analise"][kind + "_meta_atingida"]
                if g is not None:
                    goals += 1
                    reached += g is True
    # Overlapping scenarios are not an inventory; no aggregate physical or monetary totals.
    return {"recursos_estudos": sum(counts.values()), "recursos_rascunhos": counts["rascunho"],
            "recursos_em_revisao": counts["em_revisao"], "recursos_revisados": counts["revisado"],
            "recursos_rejeitados": counts["rejeitado"], "recursos_cancelados": counts["cancelado"],
            "recursos_atrasados": late, "recursos_metas_revisadas": goals,
            "recursos_metas_atingidas": reached, "recursos_metas_atingidas_pct": ratio(reached * 100, goals),
            "recursos_estimativas_emissoes_revisadas": factors}


class ResourceStore:
    def __init__(self, path):
        self.path = Path(path)
        with self.transaction() as db:
            identity = db.execute("PRAGMA application_id").fetchone()[0]
            version = db.execute("PRAGMA user_version").fetchone()[0]
            tables = {r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity == APP_ID and version == 1:
                if not TABLES <= tables:
                    raise sqlite3.DatabaseError("Invalid resource schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new resource database")
            db.execute("CREATE TABLE resource_studies(codigo TEXT PRIMARY KEY, original TEXT NOT NULL, registro TEXT NOT NULL)")
            db.execute("""CREATE TABLE resource_events(sequencia INTEGER PRIMARY KEY AUTOINCREMENT,
                operacao_id TEXT UNIQUE NOT NULL, codigo TEXT NOT NULL REFERENCES resource_studies(codigo),
                payload TEXT NOT NULL, resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX resource_history ON resource_events(codigo,sequencia)")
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
    def get(db, code):
        row = db.execute("SELECT registro FROM resource_studies WHERE codigo=?", (code,)).fetchone()
        if not row:
            raise ResourceMissing("Study not registered")
        return json.loads(row[0])

    def create(self, d):
        payload = canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior = db.execute("SELECT original,registro FROM resource_studies WHERE codigo=?", (d.codigo,)).fetchone()
            if prior:
                if prior[0] != payload:
                    raise ResourceConflict("Immutable study")
                return json.loads(prior[1])
            if db.execute("SELECT count(*) FROM resource_studies").fetchone()[0] >= MAX_STUDIES:
                raise ResourceConflict("Study limit")
            r = {**d.model_dump(mode="json"), "analise": analyze(d), "status": "rascunho",
                 "data_ultimo_evento": d.fim, "revisor_demo": None, "criado_em": now()}
            saved = canonical(r)
            db.execute("INSERT INTO resource_studies VALUES(?,?,?)", (d.codigo, payload, saved))
            return json.loads(saved)

    def event(self, d):
        payload = canonical(d.model_dump(mode="json"))
        with self.transaction() as db:
            prior = db.execute("SELECT payload,resultado FROM resource_events WHERE operacao_id=?", (d.operacao_id,)).fetchone()
            if prior:
                if prior[0] != payload:
                    raise ResourceConflict("Operation ID conflict")
                return json.loads(prior[1])
            r = self.get(db, d.codigo)
            state = r["status"]
            owner = d.ator_demo == r["responsavel_demo"]
            if state != d.estado_esperado or d.data_evento < r["data_ultimo_evento"]:
                raise ResourceConflict("State or date conflict")
            if state == "rascunho" and owner and d.acao in {"submeter", "cancelar"}:
                r["status"] = "em_revisao" if d.acao == "submeter" else "cancelado"
            elif state == "em_revisao" and not owner and d.acao in {"aprovar", "rejeitar"}:
                r["status"] = "revisado" if d.acao == "aprovar" else "rejeitado"
                r["revisor_demo"] = d.ator_demo
            else:
                raise ResourceConflict("Action or declared actor conflict")
            r["data_ultimo_evento"] = d.data_evento
            db.execute("UPDATE resource_studies SET registro=? WHERE codigo=?", (canonical(r), d.codigo))
            e = {**d.model_dump(mode="json"), "estado_novo": r["status"], "registrado_em": now()}
            cur = db.execute("INSERT INTO resource_events(operacao_id,codigo,payload,resultado) VALUES(?,?,?,?)",
                             (d.operacao_id, d.codigo, payload, canonical(e)))
            e["sequencia"] = cur.lastrowid
            saved = canonical(e)
            db.execute("UPDATE resource_events SET resultado=? WHERE sequencia=?", (saved, cur.lastrowid))
            return json.loads(saved)

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"estudos": records(db)}

    def detail(self, code):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"estudo": self.get(db, code), "eventos": [json.loads(raw) for raw, in
                db.execute("SELECT resultado FROM resource_events WHERE codigo=? ORDER BY sequencia", (code,))]}

    def indicators(self, reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return resource_metrics(db, reference)


def context(kind, code, environ=None):
    env = os.environ if environ is None else environ
    if kind == "custos":
        def cost(db):
            row = db.execute("SELECT registro FROM cost_studies WHERE codigo=?", (code,)).fetchone()
            if not row:
                return {"encontrado": False}
            r = json.loads(row[0])
            return {"encontrado": True, "tipo": r["tipo"], "situacao": r["status"]}
        result = read_source(env, "QUALITYRPA_COSTS_PATH", COST_ID, {"cost_centers", "cost_studies", "cost_events"}, cost)
    else:
        result = industrial_context("custo_hora" if kind == "equipamento" else kind, code, env)["referencia"]
    return {"referencia": result, "tipo": kind, "codigo_demo": code, "vinculo_verificado": False,
            "dados_importados": False, "somente_leitura": True}
