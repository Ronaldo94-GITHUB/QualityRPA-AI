"""IND08: synthetic document revision control and internal/5S audit records."""
import json
import sqlite3
from contextlib import closing, contextmanager
from pathlib import Path
from typing import Annotated, Literal

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.inventory import Code, now
from app.maintenance_planning import DateText, checked_date

APP_ID = 0x51525046
MAX_DOCUMENTS, MAX_REVISIONS, MAX_AUDITS = 200, 20, 300
Revision = Annotated[int, Field(ge=1, le=MAX_REVISIONS)]
OperationID = Annotated[str, Field(pattern=r"^[a-f0-9]{32}$", min_length=32, max_length=32)]
DocumentStatus = Literal["rascunho","vigente","substituida","rejeitada","obsoleta"]
AuditStatus = Literal["planejada","em_revisao","encerrada","rejeitada","cancelada"]
AuditKind = Literal["5s","interna"]
CHECKLISTS = {
    "5s": (
        ("utilizacao","Seiri — utilização: somente itens necessários"),
        ("ordenacao","Seiton — ordenação: identificação e localização"),
        ("limpeza","Seiso — limpeza: condições observadas"),
        ("padronizacao","Seiketsu — padronização: rotina definida"),
        ("disciplina","Shitsuke — disciplina: rotina seguida"),
    ),
    "interna": (
        ("procedimentos","Procedimentos revisados e disponíveis"),
        ("treinamento","Referências de capacitação registradas"),
        ("registros","Registros de processo identificados"),
        ("controle","Controles do processo consultados"),
        ("nc_capa","Não conformidades e ações acompanhadas"),
        ("indicadores","Indicadores e revisão registrados"),
    ),
}
ALL_ITEMS = tuple(key for t in CHECKLISTS.values() for key,_ in t)


class SGQConflict(ValueError):
    pass


class SGQMissing(ValueError):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)


class Simulation(Strict):
    confirma_simulacao: bool

    @field_validator("confirma_simulacao")
    @classmethod
    def require_confirmation(cls, value):
        if not value:
            raise ValueError("Explicit simulation confirmation required")
        return value


class DocumentRevision(Simulation):
    codigo: Code
    revisao: Revision
    tipo: Literal["pop","instrucao","formulario","politica"]
    setor: Code
    autor_demo: Code
    referencia_conteudo_demo: Code
    data_elaboracao: DateText

    @field_validator("data_elaboracao")
    @classmethod
    def date(cls, value):
        return checked_date(value)


class DocumentDecision(Simulation):
    operacao_id: OperationID
    codigo: Code
    revisao: Revision
    estado_esperado: DocumentStatus
    acao: Literal["aprovar","rejeitar","tornar_obsoleta"]
    revisor_demo: Code
    evidencia_demo: Code
    data_decisao: DateText

    @field_validator("data_decisao")
    @classmethod
    def date(cls, value):
        return checked_date(value)


class AuditPlan(Simulation):
    codigo: Code
    tipo: AuditKind
    setor: Code
    auditor_demo: Code
    data_planejada: DateText
    documento: Code | None = None
    revisao_documento: Revision | None = None

    @field_validator("data_planejada")
    @classmethod
    def date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def reference(self):
        if (self.documento is None) != (self.revisao_documento is None):
            raise ValueError("Supply both document and revision, or neither")
        return self


class Finding(Strict):
    item: str = Field(min_length=1,max_length=30)
    resultado: Literal["conforme","nao_conforme","nao_aplicavel"]
    evidencia_demo: Code
    nc_codigo: Code | None = None

    @model_validator(mode="after")
    def validate_finding(self):
        if self.item not in ALL_ITEMS:
            raise ValueError("Unknown checklist item")
        if self.nc_codigo is not None and self.resultado != "nao_conforme":
            raise ValueError("Only nonconforming items can reference an NC")
        return self


class AuditSubmission(Simulation):
    operacao_id: OperationID
    codigo: Code
    auditor_demo: Code
    data_inspecao: DateText
    itens: list[Finding] = Field(min_length=1,max_length=6)

    @field_validator("data_inspecao")
    @classmethod
    def date(cls, value):
        return checked_date(value)

    @model_validator(mode="after")
    def unique_items(self):
        if len({i.item for i in self.itens}) != len(self.itens):
            raise ValueError("Duplicate checklist items")
        return self


class AuditDecision(Simulation):
    operacao_id: OperationID
    codigo: Code
    estado_esperado: AuditStatus
    acao: Literal["aprovar_relatorio","rejeitar_relatorio","cancelar"]
    revisor_demo: Code
    evidencia_demo: Code
    data_decisao: DateText

    @field_validator("data_decisao")
    @classmethod
    def date(cls, value):
        return checked_date(value)


def canonical(data):
    values = data.model_dump()
    if isinstance(data, AuditSubmission):
        values["itens"].sort(key=lambda v:v["item"])
    return json.dumps(values,sort_keys=True,separators=(",",":"))


def doc_row(row):
    result = dict(row)
    result.pop("request",None)
    return result


def audit_row(row):
    result = doc_row(row)
    result["checklist"] = json.loads(result["checklist"])
    result["itens"] = json.loads(result["itens"]) if result["itens"] else []
    return result


def event_row(row):
    result = dict(row)
    result["dados"] = json.loads(result.pop("payload"))
    return result


def score(items):
    applicable = sum(i["resultado"] != "nao_aplicavel" for i in items)
    conforming = sum(i["resultado"] == "conforme" for i in items)
    return {"aplicaveis":applicable,"conformes":conforming,
            "nao_conformes":applicable-conforming,"nao_aplicaveis":len(items)-applicable,
            "conformidade_pct":round(100*conforming/applicable,2) if applicable else None,
            "vinculos_nc":sum(i.get("nc_codigo") is not None for i in items)}


class QualityAuditStore:
    def __init__(self,path):
        self.path=Path(path)
        with self.transaction() as db:
            app_id=db.execute("PRAGMA application_id").fetchone()[0]
            version=db.execute("PRAGMA user_version").fetchone()[0]
            if app_id==APP_ID and version==1:
                tables={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
                if not {"document_revisions","quality_audits","sgq_events"} <= tables:
                    raise sqlite3.DatabaseError("Invalid SGQ audit schema")
                return
            if app_id or version or db.execute("SELECT 1 FROM sqlite_master LIMIT 1").fetchone():
                raise sqlite3.DatabaseError("Not a new SGQ audit database")
            db.execute("""CREATE TABLE document_revisions(
                codigo TEXT NOT NULL,revisao INTEGER NOT NULL CHECK(revisao BETWEEN 1 AND 20),
                request TEXT NOT NULL,tipo TEXT NOT NULL,setor TEXT NOT NULL,autor_demo TEXT NOT NULL,
                referencia_conteudo_demo TEXT NOT NULL,data_elaboracao TEXT NOT NULL,
                status TEXT NOT NULL CHECK(status IN ('rascunho','vigente','substituida','rejeitada','obsoleta')),
                ultima_data TEXT NOT NULL,criado_em TEXT NOT NULL,atualizado_em TEXT NOT NULL,
                PRIMARY KEY(codigo,revisao))""")
            db.execute("CREATE UNIQUE INDEX document_current ON document_revisions(codigo) WHERE status='vigente'")
            db.execute("CREATE UNIQUE INDEX document_draft ON document_revisions(codigo) WHERE status='rascunho'")
            db.execute("""CREATE TABLE quality_audits(
                codigo TEXT PRIMARY KEY,request TEXT NOT NULL,tipo TEXT NOT NULL,setor TEXT NOT NULL,
                auditor_demo TEXT NOT NULL,data_planejada TEXT NOT NULL,documento TEXT,revisao_documento INTEGER,
                referencia_documento_demo TEXT,checklist TEXT NOT NULL,itens TEXT,
                status TEXT NOT NULL CHECK(status IN ('planejada','em_revisao','encerrada','rejeitada','cancelada')),
                ultima_data TEXT NOT NULL,criado_em TEXT NOT NULL,atualizado_em TEXT NOT NULL,
                FOREIGN KEY(documento,revisao_documento) REFERENCES document_revisions(codigo,revisao))""")
            db.execute("""CREATE TABLE sgq_events(
                sequencia INTEGER PRIMARY KEY AUTOINCREMENT,operacao_id TEXT UNIQUE NOT NULL,
                entidade TEXT NOT NULL CHECK(entidade IN ('documento','auditoria')),
                codigo TEXT NOT NULL,revisao INTEGER,tipo TEXT NOT NULL,payload TEXT NOT NULL,
                estado_novo TEXT NOT NULL,registrado_em TEXT NOT NULL)""")
            db.execute("CREATE INDEX sgq_history ON sgq_events(entidade,codigo,sequencia)")
            db.execute(f"PRAGMA application_id={APP_ID}")
            db.execute("PRAGMA user_version=1")

    @contextmanager
    def connection(self):
        with closing(sqlite3.connect(self.path,timeout=5)) as db:
            db.row_factory=sqlite3.Row
            db.execute("PRAGMA foreign_keys=ON")
            yield db

    @contextmanager
    def transaction(self):
        with self.connection() as db,db:
            db.execute("BEGIN IMMEDIATE")
            yield db

    @staticmethod
    def _document(db,codigo,revisao):
        row=db.execute("SELECT * FROM document_revisions WHERE codigo=? AND revisao=?",(codigo,revisao)).fetchone()
        if not row:
            raise SGQMissing("Document revision not registered")
        return row

    @staticmethod
    def _audit(db,codigo):
        row=db.execute("SELECT * FROM quality_audits WHERE codigo=?",(codigo,)).fetchone()
        if not row:
            raise SGQMissing("Audit not registered")
        return row

    @staticmethod
    def _retry(db,data,entity,kind):
        old=db.execute("SELECT * FROM sgq_events WHERE operacao_id=?",(data.operacao_id,)).fetchone()
        if old:
            if old["entidade"]!=entity or old["tipo"]!=kind or old["payload"]!=canonical(data):
                raise SGQConflict("Operation ID reused differently")
            return event_row(old)
        return None

    @staticmethod
    def _event(db,data,entity,kind,target,stamp):
        db.execute("""INSERT INTO sgq_events(operacao_id,entidade,codigo,revisao,tipo,payload,estado_novo,registrado_em)
            VALUES(?,?,?,?,?,?,?,?)""",(data.operacao_id,entity,data.codigo,getattr(data,"revisao",None),
                                     kind,canonical(data),target,stamp))
        return event_row(db.execute("SELECT * FROM sgq_events WHERE operacao_id=?",(data.operacao_id,)).fetchone())

    def document_create(self,data):
        with self.transaction() as db:
            old=db.execute("SELECT * FROM document_revisions WHERE codigo=? AND revisao=?",(data.codigo,data.revisao)).fetchone()
            if old:
                if old["request"]!=canonical(data):
                    raise SGQConflict("Revision reused differently")
                return doc_row(old)
            latest=db.execute("SELECT * FROM document_revisions WHERE codigo=? ORDER BY revisao DESC LIMIT 1",(data.codigo,)).fetchone()
            if latest:
                latest_date=db.execute("SELECT max(ultima_data) FROM document_revisions WHERE codigo=?",(data.codigo,)).fetchone()[0]
                if (latest["revisao"]+1!=data.revisao or latest["status"]=="rascunho" or
                    latest["tipo"]!=data.tipo or latest["setor"]!=data.setor or data.data_elaboracao<latest_date):
                    raise SGQConflict("Revision sequence, document scope or date conflict")
            elif data.revisao!=1 or db.execute("SELECT count(DISTINCT codigo) FROM document_revisions").fetchone()[0]>=MAX_DOCUMENTS:
                raise SGQConflict("First revision must be 1 or document limit reached")
            stamp=now()
            db.execute("""INSERT INTO document_revisions VALUES(?,?,?,?,?,?,?,?,'rascunho',?,?,?)""",
                (data.codigo,data.revisao,canonical(data),data.tipo,data.setor,data.autor_demo,data.referencia_conteudo_demo,
                 data.data_elaboracao,data.data_elaboracao,stamp,stamp))
            return doc_row(self._document(db,data.codigo,data.revisao))

    def document_decide(self,data):
        with self.transaction() as db:
            retry=self._retry(db,data,"documento",data.acao)
            if retry:
                return retry
            row=self._document(db,data.codigo,data.revisao)
            latest_date=db.execute("SELECT max(ultima_data) FROM document_revisions WHERE codigo=?",(data.codigo,)).fetchone()[0]
            if row["status"]!=data.estado_esperado or data.data_decisao<latest_date or data.revisor_demo==row["autor_demo"]:
                raise SGQConflict("State, date or declared independent reviewer conflict")
            stamp=now()
            if data.acao=="aprovar" and row["status"]=="rascunho":
                db.execute("""UPDATE document_revisions SET status='substituida',ultima_data=?,atualizado_em=?
                    WHERE codigo=? AND status='vigente'""",(data.data_decisao,stamp,data.codigo))
                target="vigente"
            elif data.acao=="rejeitar" and row["status"]=="rascunho":
                target="rejeitada"
            elif data.acao=="tornar_obsoleta" and row["status"]=="vigente":
                target="obsoleta"
            else:
                raise SGQConflict("Document transition not allowed")
            db.execute("UPDATE document_revisions SET status=?,ultima_data=?,atualizado_em=? WHERE codigo=? AND revisao=?",
                       (target,data.data_decisao,stamp,data.codigo,data.revisao))
            return self._event(db,data,"documento",data.acao,target,stamp)

    def list_documents(self,codigo=None,status=None,before=None,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("Invalid limit")
        clauses,args=[],[]
        for col,val in (("codigo",codigo),("status",status)):
            if val is not None:
                clauses.append(col+"=?")
                args.append(val)
        if before is not None:
            clauses.append("(codigo>? OR (codigo=? AND revisao<?))")
            args.extend((before[0],before[0],before[1]))
        where=" WHERE "+" AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows=[doc_row(r) for r in db.execute("SELECT * FROM document_revisions"+where+
                 " ORDER BY codigo,revisao DESC LIMIT ?",(*args,limit+1))]
        return {"documentos":rows[:limit],
                "proxima_pagina":{"codigo":rows[limit-1]["codigo"],"revisao":rows[limit-1]["revisao"]} if len(rows)>limit else None}

    def audit_create(self,data):
        with self.transaction() as db:
            old=db.execute("SELECT * FROM quality_audits WHERE codigo=?",(data.codigo,)).fetchone()
            if old:
                if old["request"]!=canonical(data):
                    raise SGQConflict("Audit code reused differently")
                return audit_row(old)
            if db.execute("SELECT count(*) FROM quality_audits").fetchone()[0]>=MAX_AUDITS:
                raise SGQConflict("Audit limit")
            reference=None
            if data.documento:
                document=self._document(db,data.documento,data.revisao_documento)
                if (document["status"]!="vigente" or document["setor"]!=data.setor or
                    data.data_planejada<document["ultima_data"]):
                    raise SGQConflict("Document must be current and in audit scope")
                reference=document["referencia_conteudo_demo"]
            checklist=[{"item":key,"criterio":label} for key,label in CHECKLISTS[data.tipo]]
            stamp=now()
            db.execute("""INSERT INTO quality_audits VALUES(?,?,?,?,?,?,?,?,?,?,NULL,'planejada',?,?,?)""",
                (data.codigo,canonical(data),data.tipo,data.setor,data.auditor_demo,data.data_planejada,data.documento,
                 data.revisao_documento,reference,json.dumps(checklist,ensure_ascii=False),data.data_planejada,stamp,stamp))
            return audit_row(self._audit(db,data.codigo))

    def audit_submit(self,data,nc_lookup=None):
        with self.transaction() as db:
            retry=self._retry(db,data,"auditoria","registrar_inspecao")
            if retry:
                return retry
            row=self._audit(db,data.codigo)
            if row["status"]!="planejada" or row["auditor_demo"]!=data.auditor_demo or data.data_inspecao<row["ultima_data"]:
                raise SGQConflict("Audit state, date or auditor conflict")
            checklist=json.loads(row["checklist"])
            if {x["item"] for x in checklist}!={i.item for i in data.itens}:
                raise SGQConflict("Complete frozen checklist required")
            items=[i.model_dump() for i in data.itens]
            result=score(items)
            if result["aplicaveis"]==0 or (row["tipo"]=="5s" and result["nao_aplicaveis"]):
                raise SGQConflict("At least one applicable item; all five 5S criteria required")
            refs={i["nc_codigo"] for i in items if i["nc_codigo"]}
            if refs:
                if nc_lookup is None:
                    raise SGQConflict("NC store required for references")
                ncs={n["codigo"]:n for n in nc_lookup()}
                for ref in refs:
                    if ref not in ncs:
                        raise SGQMissing("Referenced NC not found")
                    if ncs[ref]["setor"]!=row["setor"]:
                        raise SGQConflict("Referenced NC is outside audit sector")
            stamp=now()
            by_key={i["item"]:i for i in items}
            ordered=[by_key[x["item"]] for x in checklist]
            db.execute("UPDATE quality_audits SET itens=?,status='em_revisao',ultima_data=?,atualizado_em=? WHERE codigo=?",
                       (json.dumps(ordered,ensure_ascii=False),data.data_inspecao,stamp,data.codigo))
            return self._event(db,data,"auditoria","registrar_inspecao","em_revisao",stamp)

    def audit_decide(self,data):
        with self.transaction() as db:
            retry=self._retry(db,data,"auditoria",data.acao)
            if retry:
                return retry
            row=self._audit(db,data.codigo)
            if row["status"]!=data.estado_esperado or data.data_decisao<row["ultima_data"] or data.revisor_demo==row["auditor_demo"]:
                raise SGQConflict("Audit state, date or declared independent reviewer conflict")
            if data.acao=="aprovar_relatorio" and row["status"]=="em_revisao":
                target="encerrada"
            elif data.acao=="rejeitar_relatorio" and row["status"]=="em_revisao":
                target="rejeitada"
            elif data.acao=="cancelar" and row["status"] in ("planejada","em_revisao"):
                target="cancelada"
            else:
                raise SGQConflict("Audit transition not allowed")
            stamp=now()
            db.execute("UPDATE quality_audits SET status=?,ultima_data=?,atualizado_em=? WHERE codigo=?",
                       (target,data.data_decisao,stamp,data.codigo))
            return self._event(db,data,"auditoria",data.acao,target,stamp)

    def list_audits(self,status=None):
        with self.connection() as db:
            rows=db.execute("SELECT * FROM quality_audits ORDER BY codigo") if status is None else db.execute(
                "SELECT * FROM quality_audits WHERE status=? ORDER BY codigo",(status,))
            return [audit_row(r) for r in rows]

    def audit_details(self,codigo):
        with self.connection() as db:
            row=audit_row(self._audit(db,codigo))
        return {"auditoria":row,"indicadores":score(row["itens"])}

    def history(self,entity=None,codigo=None,before=None,limit=100):
        if type(limit) is not int or not 1<=limit<=100:
            raise ValueError("Invalid limit")
        clauses,args=[],[]
        for col,val in (("entidade",entity),("codigo",codigo)):
            if val is not None:
                clauses.append(col+"=?")
                args.append(val)
        if before is not None:
            clauses.append("sequencia<?")
            args.append(before)
        where=" WHERE "+" AND ".join(clauses) if clauses else ""
        with self.connection() as db:
            rows=[event_row(r) for r in db.execute("SELECT * FROM sgq_events"+where+
                   " ORDER BY sequencia DESC LIMIT ?",(*args,limit+1))]
        return {"eventos":rows[:limit],"proxima_pagina":rows[limit-1]["sequencia"] if len(rows)>limit else None}

    def indicators(self,reference):
        with self.connection() as db:
            db.execute("BEGIN")
            docs=db.execute("SELECT status,count(*) FROM document_revisions GROUP BY status").fetchall()
            audits=[audit_row(r) for r in db.execute("SELECT * FROM quality_audits")]
        doc_counts=dict(docs)
        states={s:sum(a["status"]==s for a in audits) for s in ("planejada","em_revisao","encerrada","rejeitada","cancelada")}
        summary={}
        for kind in CHECKLISTS:
            closed=[a for a in audits if a["tipo"]==kind and a["status"]=="encerrada"]
            summary[kind]={"auditorias_encerradas":len(closed),**score([i for a in closed for i in a["itens"]])}
        return {"data_referencia":reference,"documentos_por_status":{s:doc_counts.get(s,0) for s in
                ("rascunho","vigente","substituida","rejeitada","obsoleta")},
                "auditorias_por_status":states,
                "auditorias_planejadas_atrasadas":sum(a["status"]=="planejada" and a["data_planejada"]<reference for a in audits),
                "conformidade_relatorios_encerrados":summary}
