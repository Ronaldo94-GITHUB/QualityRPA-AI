"""IND15: synthetic location/lot ledger and transactional picking; no ERP writes."""
import json
import os
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import Field, field_validator, model_validator
from app.inventory import Code, now, APPLICATION_ID as INVENTORY_ID
from app.maintenance_planning import DateText, checked_date
from app.quality_audits import Simulation, OperationID
from app.purchasing import APP_ID as PURCHASE_ID
from app.production_planning import APP_ID as PCP_ID, read_source

APP_ID = 0x5152504C
MAX_LOCATIONS, MAX_LOTS, MAX_PICKS, MAX_COUNTS = 200, 500, 500, 500
Unit = Literal["UN","KG","M","L"]
Quantity = Annotated[int,Field(ge=1,le=1_000_000)]
Count = Annotated[int,Field(ge=0,le=1_000_000)]
Policy = Literal["FIFO","FEFO"]


class WarehouseConflict(ValueError):
    pass


class WarehouseMissing(ValueError):
    pass


def canonical(v):
    return json.dumps(v,sort_keys=True,separators=(",",":"),ensure_ascii=True)


class Location(Simulation):
    codigo: Code
    unidade: Unit
    capacidade: Quantity


class Receipt(Simulation):
    codigo: Code
    material: Code
    endereco: Code
    unidade: Unit
    quantidade: Quantity
    data_recebimento: DateText
    validade: DateText | None = None
    compra_demo: Code | None = None
    responsavel_demo: Code

    @field_validator("data_recebimento","validade")
    @classmethod
    def date(cls,v):
        return checked_date(v) if v is not None else None

    @model_validator(mode="after")
    def dates(self):
        if self.validade is not None and self.validade<self.data_recebimento:
            raise ValueError("Expiry precedes receipt")
        return self


class Pick(Simulation):
    codigo: Code
    material: Code
    unidade: Unit
    quantidade: Quantity
    politica: Policy
    data_referencia: DateText
    ordem_pcp_demo: Code | None = None
    responsavel_demo: Code

    @field_validator("data_referencia")
    @classmethod
    def date(cls,v):
        return checked_date(v)


class Transition(Simulation):
    codigo: Code
    operacao_id: OperationID
    estado_esperado: Literal["separado"]
    acao: Literal["expedir","cancelar"]
    data_referencia: DateText
    ator_demo: Code
    evidencia_demo: Code

    @field_validator("data_referencia")
    @classmethod
    def date(cls,v):
        return checked_date(v)


class CycleCount(Simulation):
    codigo: Code
    lote: Code
    quantidade_contada: Count
    data_referencia: DateText
    responsavel_demo: Code
    evidencia_demo: Code

    @field_validator("data_referencia")
    @classmethod
    def date(cls,v):
        return checked_date(v)


def warehouse_metrics(db,reference):
    q=lambda sql,args=():db.execute(sql,args).fetchone()[0]
    counts=dict(db.execute("SELECT status,count(*) FROM warehouse_picks GROUP BY status"))
    total=q("SELECT count(*) FROM warehouse_counts")
    matches=q("SELECT count(*) FROM warehouse_counts WHERE divergencia=0")
    result={"enderecos_logisticos":q("SELECT count(*) FROM warehouse_locations"),
            "lotes_logisticos":q("SELECT count(*) FROM warehouse_lots"),
            "lotes_com_saldo":q("SELECT count(*) FROM warehouse_lots WHERE saldo>0"),
            "lotes_vencidos":q("SELECT count(*) FROM warehouse_lots WHERE saldo>0 AND validade<?",(reference,)),
            "separacoes_logisticas":sum(counts.values()),"separacoes_pendentes":counts.get("separado",0),
            "expedicoes_simuladas":counts.get("expedido",0),"separacoes_canceladas":counts.get("cancelado",0),
            "contagens_ciclicas":total,"contagens_divergentes":total-matches,
            "acuracia_contagens_pct":round(100*matches/total,2) if total else None}
    # Never sum heterogeneous units into one quantity.
    for unit in ("UN","KG","M","L"):
        result["saldo_logistico_"+unit]=q("SELECT coalesce(sum(saldo),0) FROM warehouse_lots WHERE unidade=?",(unit,))
        result["reservado_logistico_"+unit]=q("SELECT coalesce(sum(reservado),0) FROM warehouse_lots WHERE unidade=?",(unit,))
    return result


class WarehouseStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            identity=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if identity==APP_ID and version==1:
                if not {"warehouse_locations","warehouse_lots","warehouse_picks","warehouse_allocations","warehouse_events","warehouse_counts"}<=tables:
                    raise sqlite3.DatabaseError("Invalid warehouse schema")
                return
            if identity or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new warehouse database")
            db.execute("""CREATE TABLE warehouse_locations(codigo TEXT PRIMARY KEY,unidade TEXT NOT NULL,
                capacidade INTEGER NOT NULL CHECK(capacidade BETWEEN 1 AND 1000000),original TEXT NOT NULL)""")
            db.execute("""CREATE TABLE warehouse_lots(seq INTEGER PRIMARY KEY AUTOINCREMENT,codigo TEXT UNIQUE NOT NULL,
                material TEXT NOT NULL,endereco TEXT NOT NULL REFERENCES warehouse_locations(codigo),unidade TEXT NOT NULL,
                data_recebimento TEXT NOT NULL,validade TEXT,quantidade INTEGER NOT NULL CHECK(quantidade BETWEEN 1 AND 1000000),
                saldo INTEGER NOT NULL CHECK(saldo BETWEEN 0 AND quantidade),reservado INTEGER NOT NULL CHECK(reservado BETWEEN 0 AND saldo),
                original TEXT NOT NULL,criado_em TEXT NOT NULL)""")
            db.execute("""CREATE TABLE warehouse_picks(codigo TEXT PRIMARY KEY,material TEXT NOT NULL,unidade TEXT NOT NULL,
                quantidade INTEGER NOT NULL CHECK(quantidade BETWEEN 1 AND 1000000),politica TEXT NOT NULL,data_referencia TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('separado','expedido','cancelado')),original TEXT NOT NULL,criado_em TEXT NOT NULL)""")
            db.execute("""CREATE TABLE warehouse_allocations(pedido TEXT NOT NULL REFERENCES warehouse_picks(codigo),
                lote TEXT NOT NULL REFERENCES warehouse_lots(codigo),quantidade INTEGER NOT NULL CHECK(quantidade>0),
                ordem INTEGER NOT NULL,PRIMARY KEY(pedido,lote),UNIQUE(pedido,ordem))""")
            db.execute("""CREATE TABLE warehouse_events(operacao_id TEXT PRIMARY KEY,pedido TEXT NOT NULL UNIQUE
                REFERENCES warehouse_picks(codigo),payload TEXT NOT NULL,resultado TEXT NOT NULL)""")
            db.execute("""CREATE TABLE warehouse_counts(codigo TEXT PRIMARY KEY,lote TEXT NOT NULL REFERENCES warehouse_lots(codigo),
                divergencia INTEGER NOT NULL,original TEXT NOT NULL,resultado TEXT NOT NULL)""")
            db.execute("CREATE INDEX warehouse_material ON warehouse_lots(material,unidade,data_recebimento)")
            db.execute("CREATE INDEX warehouse_lot_trace ON warehouse_allocations(lote)")
            db.execute("CREATE INDEX warehouse_lot_counts ON warehouse_counts(lote)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            db.execute("PRAGMA trusted_schema=OFF")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db,db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _row(db,table,code):
        r=db.execute(f"SELECT * FROM {table} WHERE codigo=?",(code,)).fetchone()
        if not r:
            raise WarehouseMissing("Record not registered")
        return r

    @staticmethod
    def _limit(db,table,maximum):
        if db.execute(f"SELECT count(*) FROM {table}").fetchone()[0]>=maximum:
            raise WarehouseConflict("Demonstration limit")

    @staticmethod
    def _existing(db,table,code,payload):
        r=db.execute(f"SELECT * FROM {table} WHERE codigo=?",(code,)).fetchone()
        if r and r["original"]!=payload:
            raise WarehouseConflict("Code immutable")
        return r

    @staticmethod
    def _location(db,row):
        occupied=db.execute("SELECT coalesce(sum(saldo),0) FROM warehouse_lots WHERE endereco=?",(row["codigo"],)).fetchone()[0]
        return {"codigo":row["codigo"],"unidade":row["unidade"],"capacidade":row["capacidade"],
                "ocupado":occupied,"disponivel":row["capacidade"]-occupied}

    @staticmethod
    def _lot(row):
        return {**json.loads(row["original"]),"saldo":row["saldo"],"reservado":row["reservado"],
                "disponivel":row["saldo"]-row["reservado"],"criado_em":row["criado_em"]}

    @staticmethod
    def _pick(db,row):
        allocated=[dict(r) for r in db.execute("""SELECT a.lote,a.quantidade,l.endereco,l.validade,l.data_recebimento
            FROM warehouse_allocations a JOIN warehouse_lots l ON a.lote=l.codigo
            WHERE a.pedido=? ORDER BY a.ordem""",(row["codigo"],))]
        return {**json.loads(row["original"]),"status":row["status"],"alocacoes":allocated,"criado_em":row["criado_em"]}

    def location(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            r=self._existing(db,"warehouse_locations",data.codigo,payload)
            if r:
                return self._location(db,r)
            self._limit(db,"warehouse_locations",MAX_LOCATIONS)
            db.execute("INSERT INTO warehouse_locations VALUES(?,?,?,?)",(data.codigo,data.unidade,data.capacidade,payload))
            return self._location(db,self._row(db,"warehouse_locations",data.codigo))

    def receive(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            r=self._existing(db,"warehouse_lots",data.codigo,payload)
            if r:
                return self._lot(r)
            self._limit(db,"warehouse_lots",MAX_LOTS)
            loc=self._location(db,self._row(db,"warehouse_locations",data.endereco))
            # All lots of one material use the same unit, even when depleted.
            previous=db.execute("SELECT unidade FROM warehouse_lots WHERE material=? LIMIT 1",(data.material,)).fetchone()
            if loc["unidade"]!=data.unidade or (previous and previous[0]!=data.unidade) or data.quantidade>loc["disponivel"]:
                raise WarehouseConflict("Unit or location capacity conflict")
            db.execute("""INSERT INTO warehouse_lots(codigo,material,endereco,unidade,data_recebimento,validade,
                quantidade,saldo,reservado,original,criado_em) VALUES(?,?,?,?,?,?,?,?,0,?,?)""",
                (data.codigo,data.material,data.endereco,data.unidade,data.data_recebimento,data.validade,data.quantidade,data.quantidade,payload,now()))
            return self._lot(self._row(db,"warehouse_lots",data.codigo))

    def pick(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            r=self._existing(db,"warehouse_picks",data.codigo,payload)
            if r:
                return self._pick(db,r)
            self._limit(db,"warehouse_picks",MAX_PICKS)
            # FIFO uses receipt date then insertion sequence. FEFO requires a
            # declared expiry; both exclude expired and not-yet-received lots.
            order="validade,data_recebimento,seq" if data.politica=="FEFO" else "data_recebimento,seq"
            timed=" AND validade IS NOT NULL" if data.politica=="FEFO" else ""
            rows=db.execute("""SELECT codigo,saldo-reservado AS disponivel FROM warehouse_lots
                  WHERE material=? AND unidade=? AND data_recebimento<=? AND (validade IS NULL OR validade>=?)
                  AND saldo>reservado"""+timed+" ORDER BY "+order,
                  (data.material,data.unidade,data.data_referencia,data.data_referencia)).fetchall()
            # Bound per-pick allocation receipt size without partial reservations.
            rows=rows[:30]
            if sum(r["disponivel"] for r in rows)<data.quantidade:
                raise WarehouseConflict("Insufficient eligible unreserved balance")
            db.execute("INSERT INTO warehouse_picks VALUES(?,?,?,?,?,?, 'separado',?,?)",
                (data.codigo,data.material,data.unidade,data.quantidade,data.politica,data.data_referencia,payload,now()))
            needed=data.quantidade
            for rank,row in enumerate(rows,1):
                used=min(needed,row["disponivel"])
                db.execute("UPDATE warehouse_lots SET reservado=reservado+? WHERE codigo=?",(used,row["codigo"]))
                db.execute("INSERT INTO warehouse_allocations VALUES(?,?,?,?)",(data.codigo,row["codigo"],used,rank))
                needed-=used
                if not needed:
                    break
            return self._pick(db,self._row(db,"warehouse_picks",data.codigo))

    def transition(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            prior=db.execute("SELECT payload,resultado FROM warehouse_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
            if prior:
                if prior["payload"]!=payload:
                    raise WarehouseConflict("Operation ID reused")
                return json.loads(prior["resultado"])
            pick=self._pick(db,self._row(db,"warehouse_picks",data.codigo))
            owner=data.ator_demo==pick["responsavel_demo"]
            if pick["status"]!=data.estado_esperado or data.data_referencia<pick["data_referencia"] or (data.acao=="expedir" and owner) or (data.acao=="cancelar" and not owner):
                raise WarehouseConflict("State, date or declared actor conflict")
            if data.acao=="expedir" and any(a["validade"] is not None and a["validade"]<data.data_referencia for a in pick["alocacoes"]):
                raise WarehouseConflict("Allocated lot expired")
            for a in pick["alocacoes"]:
                qty=a["quantidade"]
                db.execute("UPDATE warehouse_lots SET reservado=reservado-?,saldo=saldo-? WHERE codigo=?",
                    (qty,qty if data.acao=="expedir" else 0,a["lote"]))
            state="expedido" if data.acao=="expedir" else "cancelado"
            db.execute("UPDATE warehouse_picks SET status=? WHERE codigo=?",(state,data.codigo))
            receipt={**data.model_dump(mode="json"),"estado_novo":state,"alocacoes":pick["alocacoes"],"registrado_em":now()}
            saved=canonical(receipt)
            db.execute("INSERT INTO warehouse_events VALUES(?,?,?,?)",(data.operacao_id,data.codigo,payload,saved))
            return json.loads(saved)

    def cycle_count(self,data):
        payload=canonical(data.model_dump(mode="json"))
        with self.transaction() as db:
            r=self._existing(db,"warehouse_counts",data.codigo,payload)
            if r:
                return json.loads(r["resultado"])
            self._limit(db,"warehouse_counts",MAX_COUNTS)
            lot=self._row(db,"warehouse_lots",data.lote)
            if data.data_referencia<lot["data_recebimento"]:
                raise WarehouseConflict("Count date precedes receipt")
            delta=data.quantidade_contada-lot["saldo"]
            result={**data.model_dump(mode="json"),"saldo_esperado_atual":lot["saldo"],"divergencia":delta,
                    "saldo_ajustado":False,"registrado_em":now()}
            db.execute("INSERT INTO warehouse_counts VALUES(?,?,?,?,?)",(data.codigo,data.lote,delta,payload,canonical(result)))
            return result

    def overview(self):
        with self.connection() as db:
            db.execute("BEGIN")
            return {"enderecos":[self._location(db,r) for r in db.execute("SELECT * FROM warehouse_locations ORDER BY codigo")],
                    "lotes":[self._lot(r) for r in db.execute("SELECT * FROM warehouse_lots ORDER BY seq")],
                    "separacoes":[self._pick(db,r) for r in db.execute("SELECT * FROM warehouse_picks ORDER BY codigo")],
                    "contagens":[json.loads(r[0]) for r in db.execute("SELECT resultado FROM warehouse_counts ORDER BY codigo")]}

    def trace(self,code):
        with self.connection() as db:
            db.execute("BEGIN")
            lot=self._lot(self._row(db,"warehouse_lots",code))
            picks=[self._pick(db,r) for r in db.execute("""SELECT p.* FROM warehouse_picks p
                JOIN warehouse_allocations a ON a.pedido=p.codigo WHERE a.lote=? ORDER BY p.codigo""",(code,))]
            events=[json.loads(r[0]) for r in db.execute("""SELECT e.resultado FROM warehouse_events e
                JOIN warehouse_allocations a ON a.pedido=e.pedido WHERE a.lote=? ORDER BY e.pedido""",(code,))]
            counts=[json.loads(r[0]) for r in db.execute("SELECT resultado FROM warehouse_counts WHERE lote=? ORDER BY codigo",(code,))]
            return {"lote":lot,"separacoes":picks,"eventos":events,"contagens":counts}

    def indicators(self,reference):
        checked_date(reference)
        with self.connection() as db:
            db.execute("BEGIN")
            return warehouse_metrics(db,reference)


def context(material,compra=None,ordem=None,environ=None):
    """Read-only external context, never a receipt/pick authorization."""
    env=os.environ if environ is None else environ

    def inventory(db):
        row=db.execute("SELECT unidade,estoque_fisico,reservado FROM materials WHERE codigo=?",(material,)).fetchone()
        if not row:
            return {"encontrado":False}
        if not 0<=row[2]<=row[1]<=1_000_000:
            raise ValueError("Invalid inventory snapshot")
        return {"encontrado":True,"unidade":row[0],"disponivel":row[1]-row[2]}

    def purchases(db):
        row=db.execute("SELECT material,unidade,status,quantidade,quantidade_recebida FROM purchase_requests WHERE codigo=?",(compra,)).fetchone()
        if not row or row[0]!=material:
            return {"encontrado":False}
        return {"encontrado":True,"unidade":row[1],"situacao":row[2],"quantidade_solicitada":row[3],
                "quantidade_recebida_declarada":row[4]}

    def production(db):
        row=db.execute("SELECT registro FROM production_orders WHERE codigo=?",(ordem,)).fetchone()
        if not row:
            return {"encontrado":False}
        r=json.loads(row[0])
        bom=[m for m in r["materiais"] if m["codigo"]==material]
        if not bom:
            return {"encontrado":False}
        return {"encontrado":True,"situacao":r["status"],"unidade":bom[0]["unidade"],
                "demanda_bruta":bom[0]["quantidade_por_unidade"]*r["demanda"]}

    skipped={"status":"nao_consultada","dados":None}
    return {"estoque":read_source(env,"QUALITYRPA_INVENTORY_PATH",INVENTORY_ID,{"materials","movements"},inventory),
            "compras":read_source(env,"QUALITYRPA_PURCHASING_PATH",PURCHASE_ID,{"purchase_requests","purchase_events"},purchases) if compra else skipped,
            "pcp":read_source(env,"QUALITYRPA_PRODUCTION_PLAN_PATH",PCP_ID,{"production_shifts","production_orders","production_events"},production) if ordem else skipped,
            "leitura_atomica_global":False,"referencias_verificadas_operacionalmente":False,
            "escopo":"referencias DEMO declaradas; saldos independentes sem reconciliacao nem movimentacao cruzada"}
