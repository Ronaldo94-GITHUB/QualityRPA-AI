from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from app.security_boundary import LocalSecurityBoundary, DASHBOARD_CSP
from pydantic import BaseModel, EmailStr, Field, ConfigDict

from app.processor import processar_ocorrencia

app = FastAPI(
    title="QualityRPA AI",
    version="1.0.0",
    description="Automacao de ocorrencias de qualidade"
)

app.add_middleware(LocalSecurityBoundary)


@app.exception_handler(RequestValidationError)
async def safe_validation_error(request: Request, exc: RequestValidationError):
    # Validation failures can carry the raw input, including credentials and
    # document contents. Return a neutral error with the standard detail shape.
    return JSONResponse(status_code=422, content={
        "detail": [{"loc": ["request"], "msg": "Invalid request", "type": "value_error"}]
    })


class Ocorrencia(BaseModel):
    model_config = ConfigDict(str_strip_whitespace=True)

    nome: str = Field(min_length=2, max_length=100)
    email: EmailStr
    setor: str = Field(min_length=2, max_length=100)
    tipo_ocorrencia: str = Field(min_length=2, max_length=100)
    descricao: str = Field(min_length=5, max_length=2000)


@app.get("/health")
def health():
    return {
        "status": "online",
        "version": "1.0.0"
    }


@app.post("/processar")
def processar(ocorrencia: Ocorrencia):
    return processar_ocorrencia(ocorrencia.model_dump())


# V2 integration boundary: disabled until a local secret is configured.
import os
import secrets
from fastapi import Header, HTTPException, Depends
from app.quality_triage import TriageInput, TriageResult, classificar

def require_integration_key(x_api_key: str | None = Header(default=None)):
    expected = os.environ.get("QUALITYRPA_INTEGRATION_KEY", "")
    if len(expected) < 32:
        raise HTTPException(status_code=503, detail="Integration disabled")
    if not x_api_key or not secrets.compare_digest(x_api_key.encode(), expected.encode()):
        raise HTTPException(status_code=401, detail="Invalid integration credentials")

@app.post("/api/v2/triagem", response_model=TriageResult,
          dependencies=[Depends(require_integration_key)],
          operation_id="classificarOcorrencia")
def triagem(ocorrencia: TriageInput):
    return classificar(ocorrencia)


from app.quality_agent import AgentResult, analisar

@app.post("/api/v2/agentes/qualidade", response_model=AgentResult,
          dependencies=[Depends(require_integration_key)],
          operation_id="analisarQualidade")
def agente_qualidade(ocorrencia: TriageInput):
    return analisar(ocorrencia)


from app.quality_methods import FMEAInput, Plano5W2H, calcular_fmea
from app.continuous_improvement import PDCA, EightD, Ishikawa, FiveWhys, resumo_investigacao
from app.quality_statistics import DMAIC, pareto, process_statistics
from pydantic import BaseModel, ConfigDict, Field

class ParetoRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    counts: dict[str, int] = Field(max_length=1000)

class StatisticsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    values: list[float] = Field(min_length=2, max_length=100000)
    lsl: float
    usl: float

@app.post("/api/v2/qualidade/fmea", dependencies=[Depends(require_integration_key)])
def quality_fmea(data: FMEAInput):
    return calcular_fmea(data)

@app.post("/api/v2/qualidade/5w2h", dependencies=[Depends(require_integration_key)])
def quality_plan(data: Plano5W2H):
    return {"registro": data.model_dump(), "revisao_humana": True, "acao_autorizada": False}

@app.post("/api/v2/qualidade/pdca", dependencies=[Depends(require_integration_key)])
def quality_pdca(data: PDCA):
    return resumo_investigacao(data)

@app.post("/api/v2/qualidade/8d", dependencies=[Depends(require_integration_key)])
def quality_8d(data: EightD):
    return resumo_investigacao(data)

@app.post("/api/v2/qualidade/ishikawa", dependencies=[Depends(require_integration_key)])
def quality_ishikawa(data: Ishikawa):
    return resumo_investigacao(data)

@app.post("/api/v2/qualidade/5porques", dependencies=[Depends(require_integration_key)])
def quality_whys(data: FiveWhys):
    return resumo_investigacao(data)

@app.post("/api/v2/qualidade/dmaic", dependencies=[Depends(require_integration_key)])
def quality_dmaic(data: DMAIC):
    return {"registro": data.model_dump(), "revisao_humana": True, "acao_autorizada": False}

@app.post("/api/v2/qualidade/pareto", dependencies=[Depends(require_integration_key)])
def quality_pareto(data: ParetoRequest):
    try:
        return {"categorias": pareto(data.counts), "revisao_humana": True}
    except ValueError:
        raise HTTPException(status_code=422, detail="Invalid counts")

@app.post("/api/v2/qualidade/estatistica", dependencies=[Depends(require_integration_key)])
def quality_statistics(data: StatisticsRequest):
    try:
        return process_statistics(data.values, data.lsl, data.usl)
    except (ValueError, ArithmeticError):
        raise HTTPException(status_code=422, detail="Invalid statistical sample")


from app.industrial_metrics import ProductionInput, MaintenanceInput, production_metrics, maintenance_metrics

@app.post("/api/v2/industrial/producao", dependencies=[Depends(require_integration_key)])
def industrial_production(data: ProductionInput):
    return production_metrics(data)

@app.post("/api/v2/industrial/manutencao", dependencies=[Depends(require_integration_key)])
def industrial_maintenance(data: MaintenanceInput):
    return maintenance_metrics(data)


from pathlib import Path
from fastapi.responses import HTMLResponse

@app.get("/dashboard", response_class=HTMLResponse, include_in_schema=False)
def industrial_dashboard():
    return HTMLResponse(Path(__file__).with_name("dashboard.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


from datetime import datetime
from typing import Literal
from fastapi import Query
from app.industrial_history import HistoryStore, HistoryConflict
import sqlite3

HistoryKind = Literal["production", "maintenance", "quality"]

class HistoryEntry(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: HistoryKind
    sector: str = Field(min_length=1, max_length=100)
    equipment: str = Field(min_length=1, max_length=100)
    result: dict
    capture_id: str | None = Field(default=None, min_length=1, max_length=64)

def history_store():
    path = os.environ.get("QUALITYRPA_HISTORY_PATH")
    if not path:
        raise HTTPException(503, "History disabled")
    reject_special_ledger_collision(path)
    try:
        return HistoryStore(Path(path))
    except sqlite3.Error:
        raise HTTPException(503, "History unavailable")

@app.post("/api/v2/historico", status_code=201, dependencies=[Depends(require_integration_key)])
def save_history(data: HistoryEntry):
    try:
        identifier = history_store().save(data.kind, data.sector, data.equipment, data.result, data.capture_id)
        return {"id": identifier, "source": "client_reported", "verified": False}
    except HistoryConflict:
        raise HTTPException(409, "Capture ID conflict")
    except (ValueError, TypeError):
        raise HTTPException(422, "Invalid history entry")
    except sqlite3.Error:
        raise HTTPException(503, "History unavailable")

@app.get("/api/v2/historico", dependencies=[Depends(require_integration_key)])
def read_history(kind: HistoryKind | None = None,
                 sector: str | None = Query(None, max_length=100),
                 equipment: str | None = Query(None, max_length=100),
                 start: datetime | None = None, end: datetime | None = None,
                 limit: int = Query(100, ge=1, le=500)):
    try:
        if start and end and start >= end:
            raise ValueError("Invalid interval")
        rows = history_store().list(kind, sector, equipment, start, end, limit)
        return {"records": rows, "source": "client_reported", "verified": False}
    except (ValueError, TypeError):
        raise HTTPException(422, "Invalid history filters")
    except sqlite3.Error:
        raise HTTPException(503, "History unavailable")


from app.document_analysis import analyze_document
from app.document_ocr import recognize_png, OCRUnavailable
import base64
import binascii

class DocumentTextRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    text: str = Field(min_length=1, max_length=100000)

class DocumentImageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    image_base64: str = Field(min_length=44, max_length=6990508)
    language: Literal["por", "eng", "por+eng"] = "por+eng"

@app.post("/api/v2/documentos/analisar", dependencies=[Depends(require_integration_key)])
def document_analyze(data: DocumentTextRequest):
    try:
        return analyze_document(data.text)
    except ValueError:
        raise HTTPException(422, "Invalid document text")

@app.post("/api/v2/documentos/ocr", dependencies=[Depends(require_integration_key)])
def document_recognize(data: DocumentImageRequest):
    if os.environ.get("QUALITYRPA_OCR_ENABLED") != "true":
        raise HTTPException(503, "OCR disabled")
    try:
        raw = base64.b64decode(data.image_base64, validate=True)
        return recognize_png(raw, data.language)
    except (ValueError, binascii.Error):
        raise HTTPException(422, "Invalid PNG")
    except OCRUnavailable:
        raise HTTPException(503, "OCR unavailable")


@app.post("/api/v2/agentes/documental", dependencies=[Depends(require_integration_key)])
def document_agent(data: DocumentTextRequest):
    analysis = document_analyze(data)
    return {"analise": analysis,
            "recomendacao": "Confira os campos com o documento original antes de qualquer registro.",
            "revisao_humana": True, "execucao_autonoma": False,
            "metodo": "regras_locais"}

@app.get("/documentos", response_class=HTMLResponse, include_in_schema=False)
def document_dashboard():
    return HTMLResponse(Path(__file__).with_name("documents.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.erp_contracts import ERPPreview, preview

@app.post("/api/v2/erp/simular", dependencies=[Depends(require_integration_key)])
def erp_preview(data: ERPPreview):
    return preview(data)


@app.post("/api/v2/agentes/erp", dependencies=[Depends(require_integration_key)])
def erp_agent(data: ERPPreview):
    return {"simulacao": preview(data),
            "recomendacao": "Valide a referencia e o contrato do ERP antes de qualquer integracao real.",
            "revisao_humana": True, "execucao_autonoma": False}

@app.get("/erp", response_class=HTMLResponse, include_in_schema=False)
def erp_dashboard():
    return HTMLResponse(Path(__file__).with_name("erp.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.agent_registry import AgentRequest, dispatch

@app.post("/api/v2/agentes/consultar", dependencies=[Depends(require_integration_key)])
def consult_agent(data: AgentRequest):
    return dispatch(data)


@app.get("/agentes", response_class=HTMLResponse, include_in_schema=False)
def agents_dashboard():
    return HTMLResponse(Path(__file__).with_name("agents.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.agent_orchestrator import WorkflowRequest, orchestrate

@app.post("/api/v2/agentes/orquestrar", dependencies=[Depends(require_integration_key)])
def orchestrate_agents(data: WorkflowRequest):
    allowed = os.getenv('QUALITYRPA_ALLOWED_WORKFLOWS', 'industrial,documental,automacao').split(',')
    if data.fluxo not in {item.strip() for item in allowed}:
        raise HTTPException(status_code=403, detail='Workflow disabled')
    return orchestrate(data)


@app.get("/orquestrador", response_class=HTMLResponse, include_in_schema=False)
def orchestrator_dashboard():
    return HTMLResponse(Path(__file__).with_name("orchestrator.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.knowledge_base import KnowledgeQuery, retrieve

@app.post("/api/v2/conhecimento/consultar", dependencies=[Depends(require_integration_key)])
def knowledge_query(data: KnowledgeQuery):
    return retrieve(data)


@app.get("/conhecimento", response_class=HTMLResponse, include_in_schema=False)
def knowledge_dashboard():
    return HTMLResponse(Path(__file__).with_name("knowledge.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.knowledge_vectors import retrieve_vectors

@app.post("/api/v2/conhecimento/vetores", dependencies=[Depends(require_integration_key)])
def knowledge_vector_query(data: KnowledgeQuery):
    return retrieve_vectors(data)


from app.knowledge_pipeline import retrieve_context

@app.post("/api/v2/conhecimento/hibrido", dependencies=[Depends(require_integration_key)])
def knowledge_hybrid_query(data: KnowledgeQuery):
    return retrieve_context(data)


from app.ai_gateway import answer_query
from app.ai_guardrails import screen
from app.ai_audit import AuditStore
from app.ai_limits import RequestLimiter
import sqlite3

ai_limiter = RequestLimiter()

def record_ai_event(event):
    path = os.getenv("QUALITYRPA_AI_AUDIT_PATH")
    if path:
        reject_special_ledger_collision(path)
        try:
            AuditStore(path).record(event)
        except sqlite3.Error:
            raise HTTPException(status_code=503, detail="Audit unavailable")

@app.get("/api/v2/ia/auditoria", dependencies=[Depends(require_integration_key)])
def ai_audit_counts():
    path = os.getenv("QUALITYRPA_AI_AUDIT_PATH")
    if not path:
        raise HTTPException(status_code=503, detail="Audit not configured")
    reject_special_ledger_collision(path)
    try:
        counts = AuditStore(path).counts()
    except sqlite3.Error:
        raise HTTPException(status_code=503, detail="Audit unavailable")
    return JSONResponse({"eventos": counts, "escopo": "local_global"},
                        headers={"Cache-Control": "no-store"})


@app.post("/api/v2/ia/consultar", dependencies=[Depends(require_integration_key)])
def ai_gateway_query(data: KnowledgeQuery, x_ai_session: str | None = Header(default=None)):
    if x_ai_session is not None:
        try:
            ai_sessions.read(x_ai_session)
        except KeyError:
            raise HTTPException(status_code=404, detail="Session unavailable")
    if not ai_limiter.allow():
        raise HTTPException(status_code=429, detail="Request limit reached", headers={"Retry-After": "60"})
    checked = screen(data.consulta)
    if checked["blocked"]:
        record_ai_event("input_blocked")
        raise HTTPException(status_code=422, detail="Query blocked by input policy")
    if checked["redacted"]:
        record_ai_event("input_masked")
    result = answer_query(KnowledgeQuery(consulta=checked["text"], limite=data.limite))
    if result["saida_bloqueada"]:
        record_ai_event("output_blocked")
    if result["saida_mascarada"]:
        record_ai_event("output_masked")
    result["dados_mascarados"] = checked["redacted"]
    if x_ai_session is not None:
        try:
            ai_sessions.append(x_ai_session, [item["fonte"] for item in result["fontes"]])
        except KeyError:
            raise HTTPException(status_code=404, detail="Session unavailable")
    record_ai_event("query_completed")
    return JSONResponse({**result, "conexao_externa": False, "geracao_llm": False},
                        headers={"Cache-Control": "no-store"})


from app.ai_memory import SessionMemory

ai_sessions = SessionMemory()

@app.post("/api/v2/ia/sessoes", dependencies=[Depends(require_integration_key)], status_code=201)
def create_ai_session():
    try:
        token = ai_sessions.create()
    except OverflowError:
        raise HTTPException(status_code=429, detail="Session capacity reached")
    return JSONResponse({"sessao": token, "ttl_seconds": 900}, status_code=201,
                        headers={"Cache-Control": "no-store"})

@app.get("/api/v2/ia/sessoes", dependencies=[Depends(require_integration_key)])
def read_ai_session(x_ai_session: str = Header(...)):
    try:
        entries = ai_sessions.read(x_ai_session)
    except KeyError:
        raise HTTPException(status_code=404, detail="Session unavailable")
    return JSONResponse({"referencias": entries}, headers={"Cache-Control": "no-store"})

@app.delete("/api/v2/ia/sessoes", dependencies=[Depends(require_integration_key)])
def delete_ai_session(x_ai_session: str = Header(...)):
    try:
        deleted = ai_sessions.delete(x_ai_session)
    except KeyError:
        deleted = False
    if not deleted:
        raise HTTPException(status_code=404, detail="Session unavailable")
    return JSONResponse({"excluida": True}, headers={"Cache-Control": "no-store"})



@app.get("/inteligencia", response_class=HTMLResponse, include_in_schema=False)
def intelligence_dashboard():
    return HTMLResponse(Path(__file__).with_name("intelligence.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from app.automation_workflow import WorkflowStart, WorkflowDecision, WorkflowStore, WorkflowConflict

def automation_store():
    path=os.getenv("QUALITYRPA_AUTOMATION_PATH")
    if not path:
        raise HTTPException(status_code=503,detail="Automation not configured")
    reject_special_ledger_collision(path)
    return WorkflowStore(path)

@app.post("/api/v2/automacao/processos", dependencies=[Depends(require_integration_key)], status_code=201)
def automation_start(data: WorkflowStart):
    try:
        store=automation_store()
        return store.read(store.start(data))
    except WorkflowConflict:
        raise HTTPException(status_code=409,detail="Request conflict")
    except sqlite3.Error:
        raise HTTPException(status_code=503,detail="Automation unavailable")

@app.get("/api/v2/automacao/processos/{identifier}", dependencies=[Depends(require_integration_key)])
def automation_read(identifier: str):
    try:
        result=automation_store().read(identifier)
    except sqlite3.Error:
        raise HTTPException(status_code=503,detail="Automation unavailable")
    if result is None:
        raise HTTPException(status_code=404,detail="Process unavailable")
    return result

@app.post("/api/v2/automacao/processos/{identifier}/decisao", dependencies=[Depends(require_integration_key)])
def automation_decide(identifier: str,data: WorkflowDecision):
    try:
        store=automation_store()
        if not store.decide(identifier,data.decisao):
            raise HTTPException(status_code=409,detail="Process not pending")
        return store.read(identifier)
    except sqlite3.Error:
        raise HTTPException(status_code=503,detail="Automation unavailable")

@app.get("/api/v2/automacao/indicadores", dependencies=[Depends(require_integration_key)])
def automation_metrics():
    try:
        return automation_store().metrics()
    except sqlite3.Error:
        raise HTTPException(status_code=503,detail="Automation unavailable")


@app.get("/automacao", response_class=HTMLResponse, include_in_schema=False)
def automation_dashboard():
    return HTMLResponse(Path(__file__).with_name("automation.html").read_text(encoding="utf-8"),
        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                 "Content-Security-Policy":"default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'"})


from typing import Literal as AutomationLiteral
from fastapi import Query as AutomationQuery

@app.get("/api/v2/automacao/historico", dependencies=[Depends(require_integration_key)])
def automation_history(
    status: AutomationLiteral["pending","approved","rejected","cancelled","expired"] | None = None,
    prioridade: AutomationLiteral["critica","alta","revisao"] | None = None,
    limite: int = AutomationQuery(100,ge=1,le=500)):
    try:
        rows=automation_store().history(status,prioridade,limite)
    except sqlite3.Error:
        raise HTTPException(status_code=503,detail="Automation unavailable")
    return JSONResponse({"processos":rows,"modo":"simulacao_local","escopo":"local_global"},
                        headers={"Cache-Control":"no-store"})


from fastapi.responses import Response
from zoneinfo import ZoneInfoNotFoundError
from app.automation_export import history_xlsx, XLSX_MIME

@app.get("/api/v2/automacao/historico/xlsx",
         dependencies=[Depends(require_integration_key)], response_class=Response,
         responses={200: {"content": {XLSX_MIME: {"schema": {"type": "string", "format": "binary"}}},
                          "description": "Histórico Excel"}})
def automation_history_xlsx(
    status: AutomationLiteral["pending","approved","rejected","cancelled","expired"] | None = None,
    prioridade: AutomationLiteral["critica","alta","revisao"] | None = None,
    limite: int = AutomationQuery(100,ge=1,le=500)):
    try:
        rows = automation_store().history(status, prioridade, limite)
        content = history_xlsx(rows, status=status, priority=prioridade, limit=limite)
    except (sqlite3.Error, ZoneInfoNotFoundError):
        raise HTTPException(status_code=503, detail="Automation export unavailable")
    return Response(content, media_type=XLSX_MIME, headers={
        "Cache-Control": "no-store",
        "Content-Disposition": 'attachment; filename="qualityrpa-automation.xlsx"',
        "X-Content-Type-Options": "nosniff",
    })

# V3 independent planning: synthetic data, no ERP operation or stock mutation.
from app.material_planning import MaterialPlan, plan_materials

@app.post("/api/v3/materiais/planejar", dependencies=[Depends(require_integration_key)])
def material_planning(data: MaterialPlan):
    return plan_materials(data)

@app.get("/materiais", response_class=HTMLResponse, include_in_schema=False)
def material_dashboard():
    return HTMLResponse(Path(__file__).with_name("materials.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY",
                                 "Content-Security-Policy": DASHBOARD_CSP})


# IND02: separate synthetic local warehouse. No external ERP or autonomous action.
from app.inventory import (
    Code, MaterialCreate, StockMovement, InventoryStore, InventoryConflict, InventoryMissing
)

def inventory_store():
    path = os.getenv("QUALITYRPA_INVENTORY_PATH")
    if not path:
        raise HTTPException(503, "Inventory disabled")
    resolved = Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH", "QUALITYRPA_AUTOMATION_PATH", "QUALITYRPA_AI_AUDIT_PATH", "QUALITYRPA_ASSETS_PATH", "QUALITYRPA_WORK_ORDERS_PATH", "QUALITYRPA_PURCHASING_PATH", "QUALITYRPA_NC_PATH", "QUALITYRPA_SGQ_AUDIT_PATH", "QUALITYRPA_ADMIN_PATH"):
        other = os.getenv(variable)
        if other and resolved == Path(other).resolve():
            raise HTTPException(503, "Inventory path must be separate")
    reject_special_ledger_collision(resolved)
    return InventoryStore(resolved)

def inventory_response(**values):
    return {**values, "modo": "simulacao_local", "revisao_humana": True,
            "acao_autorizada": False, "gravacao_externa": False}

@app.post("/api/v3/estoque/materiais", status_code=201, dependencies=[Depends(require_integration_key)])
def inventory_create(data: MaterialCreate):
    try:
        return inventory_response(material=inventory_store().create(data))
    except InventoryConflict:
        raise HTTPException(409, "Material conflict or demonstration limit")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Inventory unavailable")

@app.get("/api/v3/estoque/materiais", dependencies=[Depends(require_integration_key)])
def inventory_list():
    try:
        return inventory_response(materiais=inventory_store().list_materials())
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Inventory unavailable")

@app.post("/api/v3/estoque/movimentos", status_code=201, dependencies=[Depends(require_integration_key)])
def inventory_move(data: StockMovement):
    try:
        return inventory_response(movimento=inventory_store().move(data))
    except InventoryConflict:
        raise HTTPException(409, "Movement conflict or insufficient balance")
    except InventoryMissing:
        raise HTTPException(404, "Material not registered")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Inventory unavailable")

@app.get("/api/v3/estoque/movimentos", dependencies=[Depends(require_integration_key)])
def inventory_history(codigo: Code | None = None, before: int | None = Query(None, ge=1, le=9223372036854775807),
                      limit: int = Query(100, ge=1, le=100)):
    try:
        return inventory_response(**inventory_store().list_movements(codigo, before, limit))
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Inventory unavailable")

@app.get("/estoque", response_class=HTMLResponse, include_in_schema=False)
def inventory_dashboard():
    return HTMLResponse(Path(__file__).with_name("inventory.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY",
                                 "Content-Security-Policy": DASHBOARD_CSP})


# IND03: a read-only PCM snapshot; allocation never commits stock or orders.
from app.maintenance_planning import MaintenancePlan, plan_maintenance

@app.post("/api/v3/pcm/programar", dependencies=[Depends(require_integration_key)])
def pcm_plan(data: MaintenancePlan):
    try:
        return plan_maintenance(data, inventory_store().list_materials())
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Inventory unavailable")

@app.get("/pcm", response_class=HTMLResponse, include_in_schema=False)
def pcm_dashboard():
    return HTMLResponse(Path(__file__).with_name("pcm.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY",
                                 "Content-Security-Policy": DASHBOARD_CSP})


# IND04: separate synthetic asset registry and recurrence, never a real service order.
from app.assets import (
    AssetStore, AssetCreate, PreventiveCreate, Completion, ScheduleWindow,
    AssetConflict, AssetMissing,
)

def asset_store():
    path = os.getenv("QUALITYRPA_ASSETS_PATH")
    if not path:
        raise HTTPException(503, "Assets disabled")
    resolved = Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH", "QUALITYRPA_AUTOMATION_PATH",
                     "QUALITYRPA_AI_AUDIT_PATH", "QUALITYRPA_INVENTORY_PATH", "QUALITYRPA_WORK_ORDERS_PATH", "QUALITYRPA_PURCHASING_PATH", "QUALITYRPA_NC_PATH", "QUALITYRPA_SGQ_AUDIT_PATH", "QUALITYRPA_ADMIN_PATH"):
        other = os.getenv(variable)
        if other and resolved == Path(other).resolve():
            raise HTTPException(503, "Asset path must be separate")
    reject_special_ledger_collision(resolved)
    return AssetStore(resolved)

def asset_operation(operation, *args, **kwargs):
    try:
        return operation(*args, **kwargs)
    except AssetConflict:
        raise HTTPException(409, "Asset or preventive cycle conflict")
    except AssetMissing:
        raise HTTPException(404, "Asset or preventive plan not registered")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Assets unavailable")

@app.post("/api/v3/ativos", status_code=201, dependencies=[Depends(require_integration_key)])
def asset_create(data: AssetCreate):
    return inventory_response(ativo=asset_operation(lambda: asset_store().create_asset(data)))

@app.get("/api/v3/ativos", dependencies=[Depends(require_integration_key)])
def asset_list():
    return inventory_response(ativos=asset_operation(lambda: asset_store().list_assets()))

@app.post("/api/v3/ativos/planos", status_code=201, dependencies=[Depends(require_integration_key)])
def asset_create_plan(data: PreventiveCreate):
    return inventory_response(plano=asset_operation(lambda: asset_store().create_plan(data)))

@app.get("/api/v3/ativos/planos", dependencies=[Depends(require_integration_key)])
def asset_plans():
    return inventory_response(planos=asset_operation(lambda: asset_store().list_plans()))

@app.post("/api/v3/ativos/conclusoes", status_code=201, dependencies=[Depends(require_integration_key)])
def asset_complete(data: Completion):
    return inventory_response(conclusao=asset_operation(lambda: asset_store().complete(data)))

@app.get("/api/v3/ativos/conclusoes", dependencies=[Depends(require_integration_key)])
def asset_completions(plano: Code | None = None, before: int | None = Query(None, ge=1, le=9223372036854775807),
                      limit: int = Query(100, ge=1, le=100)):
    return inventory_response(**asset_operation(lambda: asset_store().list_completions(plano, before, limit)))

@app.post("/api/v3/ativos/programar", dependencies=[Depends(require_integration_key)])
def asset_schedule(data: ScheduleWindow):
    return asset_operation(lambda: asset_store().schedule(data, inventory_store().list_materials()))

@app.get("/ativos", response_class=HTMLResponse, include_in_schema=False)
def assets_dashboard():
    return HTMLResponse(Path(__file__).with_name("assets.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control": "no-store",
                                 "X-Content-Type-Options": "nosniff",
                                 "Referrer-Policy": "no-referrer",
                                 "X-Frame-Options": "DENY",
                                 "Content-Security-Policy": DASHBOARD_CSP})


# IND05: demonstrative service orders, no real dispatch, financial or stock effects.
from app.work_orders import (
    WorkOrderStore, WorkOrderCreate, OrderTransition, OrderStatus,
    OrderConflict, OrderMissing, order_material_snapshot,
)

def work_order_store():
    path = os.getenv("QUALITYRPA_WORK_ORDERS_PATH")
    if not path:
        raise HTTPException(503, "Work orders disabled")
    resolved = Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH", "QUALITYRPA_AUTOMATION_PATH",
                     "QUALITYRPA_AI_AUDIT_PATH", "QUALITYRPA_INVENTORY_PATH", "QUALITYRPA_ASSETS_PATH", "QUALITYRPA_PURCHASING_PATH", "QUALITYRPA_NC_PATH", "QUALITYRPA_SGQ_AUDIT_PATH", "QUALITYRPA_ADMIN_PATH"):
        other = os.getenv(variable)
        if other and resolved == Path(other).resolve():
            raise HTTPException(503, "Work order path must be separate")
    reject_special_ledger_collision(resolved)
    return WorkOrderStore(resolved)

def work_order_operation(operation):
    try:
        return inventory_response(**operation(), execucao_operacional=False)
    except OrderConflict:
        raise HTTPException(409, "Order or transition conflict")
    except OrderMissing:
        raise HTTPException(404, "Order, asset or plan not registered")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Work orders unavailable")

@app.post("/api/v3/os", status_code=201, dependencies=[Depends(require_integration_key)])
def work_order_create(data: WorkOrderCreate):
    return work_order_operation(lambda: {"ordem":work_order_store().create(data,asset_store())})

@app.get("/api/v3/os", dependencies=[Depends(require_integration_key)])
def work_order_list(status: OrderStatus | None = None, equipamento: Code | None = None):
    return work_order_operation(lambda: {"ordens":work_order_store().list_orders(status,equipamento)})

@app.post("/api/v3/os/transicoes", status_code=201, dependencies=[Depends(require_integration_key)])
def work_order_transition(data: OrderTransition):
    return work_order_operation(lambda: {"evento":work_order_store().transition(data)})

@app.get("/api/v3/os/historico", dependencies=[Depends(require_integration_key)])
def work_order_history(codigo: Code | None = None, before: int | None = Query(None, ge=1,le=9223372036854775807),
                       limit: int = Query(100,ge=1,le=100)):
    return work_order_operation(lambda: work_order_store().history(codigo,before,limit))

@app.get("/api/v3/os/materiais", dependencies=[Depends(require_integration_key)])
def work_order_materials():
    return work_order_operation(lambda: order_material_snapshot(
        work_order_store().list_orders(),inventory_store().list_materials()))

@app.get("/ordens-servico", response_class=HTMLResponse, include_in_schema=False)
def work_orders_dashboard():
    return HTMLResponse(Path(__file__).with_name("work_orders.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer", "X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND06: purchasing simulation. No supplier contact, payment, or stock movement.
from app.purchasing import (
    PurchaseStore, SupplierCreate, PurchaseCreate, QuoteCreate, PurchaseTransition,
    Status as PurchaseStatus, PurchaseConflict, PurchaseMissing, shortage_snapshot,
)


def purchasing_store():
    path = os.getenv("QUALITYRPA_PURCHASING_PATH")
    if not path:
        raise HTTPException(503, "Purchasing disabled")
    resolved = Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH", "QUALITYRPA_AUTOMATION_PATH", "QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH", "QUALITYRPA_ASSETS_PATH", "QUALITYRPA_WORK_ORDERS_PATH", "QUALITYRPA_NC_PATH", "QUALITYRPA_SGQ_AUDIT_PATH", "QUALITYRPA_ADMIN_PATH"):
        other = os.getenv(variable)
        if other and resolved == Path(other).resolve():
            raise HTTPException(503, "Purchasing path must be separate")
    reject_special_ledger_collision(resolved)
    return PurchaseStore(resolved)


def purchasing_operation(operation):
    try:
        return inventory_response(**operation(), compra_real=False, pagamento_real=False,
                                  movimentacao_estoque=False)
    except PurchaseConflict:
        raise HTTPException(409, "Purchase, quote or transition conflict")
    except PurchaseMissing:
        raise HTTPException(404, "Material, request or supplier not registered")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "Purchasing unavailable")


@app.post("/api/v3/compras/fornecedores", status_code=201, dependencies=[Depends(require_integration_key)])
def purchasing_supplier_create(data: SupplierCreate):
    return purchasing_operation(lambda: {"fornecedor": purchasing_store().supplier(data)})


@app.get("/api/v3/compras/fornecedores", dependencies=[Depends(require_integration_key)])
def purchasing_suppliers():
    return purchasing_operation(lambda: {"fornecedores": purchasing_store().suppliers()})


@app.get("/api/v3/compras/necessidades", dependencies=[Depends(require_integration_key)])
def purchasing_needs():
    return purchasing_operation(lambda: {"necessidades": shortage_snapshot(
        inventory_store().list_materials(), work_order_store().list_orders(), purchasing_store().list_requests())})


@app.post("/api/v3/compras", status_code=201, dependencies=[Depends(require_integration_key)])
def purchasing_create(data: PurchaseCreate):
    return purchasing_operation(lambda: {"solicitacao": purchasing_store().create(data, inventory_store(), work_order_store())})


@app.get("/api/v3/compras", dependencies=[Depends(require_integration_key)])
def purchasing_list(status: PurchaseStatus | None = None):
    return purchasing_operation(lambda: {"solicitacoes": purchasing_store().list_requests(status)})


@app.post("/api/v3/compras/cotacoes", status_code=201, dependencies=[Depends(require_integration_key)])
def purchasing_quote_create(data: QuoteCreate):
    return purchasing_operation(lambda: {"cotacao": purchasing_store().quote(data)})


@app.get("/api/v3/compras/cotacoes", dependencies=[Depends(require_integration_key)])
def purchasing_quotes(codigo: Code):
    return purchasing_operation(lambda: {"cotacoes": purchasing_store().quotes(codigo)})


@app.post("/api/v3/compras/transicoes", status_code=201, dependencies=[Depends(require_integration_key)])
def purchasing_transition(data: PurchaseTransition):
    return purchasing_operation(lambda: {"evento": purchasing_store().transition(data)})


@app.get("/api/v3/compras/historico", dependencies=[Depends(require_integration_key)])
def purchasing_history(codigo: Code | None = None, before: int | None = Query(None, ge=1, le=9223372036854775807),
                       limit: int = Query(100, ge=1, le=100)):
    return purchasing_operation(lambda: purchasing_store().history(codigo, before, limit))


@app.get("/compras", response_class=HTMLResponse, include_in_schema=False)
def purchasing_dashboard():
    return HTMLResponse(Path(__file__).with_name("purchasing.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer", "X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND07: synthetic SGQ and CAPA. No operational authorization or automatic causal confirmation.
from app.nonconformities import (
    NCStore, NCRegister, Investigation, ActionCreate, ActionComplete, NCTransition,
    Status as NCStatus, Cycle as NCCycle, NCConflict, NCMissing, method_view,
)
from app.maintenance_planning import DateText, checked_date


def nc_store():
    path = os.getenv("QUALITYRPA_NC_PATH")
    if not path:
        raise HTTPException(503, "SGQ disabled")
    resolved = Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH", "QUALITYRPA_AUTOMATION_PATH", "QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH", "QUALITYRPA_ASSETS_PATH", "QUALITYRPA_WORK_ORDERS_PATH",
                     "QUALITYRPA_PURCHASING_PATH", "QUALITYRPA_SGQ_AUDIT_PATH", "QUALITYRPA_ADMIN_PATH"):
        other = os.getenv(variable)
        if other and resolved == Path(other).resolve():
            raise HTTPException(503, "SGQ path must be separate")
    reject_special_ledger_collision(resolved)
    return NCStore(resolved)


def nc_operation(operation):
    try:
        return inventory_response(**{**operation(), "execucao_operacional":False,
                                     "evidencia_verificada_externamente":False, "conformidade_certificada":False})
    except NCConflict:
        raise HTTPException(409, "NC, action, review or cycle conflict")
    except NCMissing:
        raise HTTPException(404, "NC, action or cycle not registered")
    except (sqlite3.Error, OSError):
        raise HTTPException(503, "SGQ unavailable")


@app.post("/api/v3/nc", status_code=201, dependencies=[Depends(require_integration_key)])
def nc_register(data: NCRegister):
    return nc_operation(lambda: {"registro":nc_store().register(data)})


@app.get("/api/v3/nc", dependencies=[Depends(require_integration_key)])
def nc_list(status: NCStatus | None = None):
    return nc_operation(lambda: {"registros":nc_store().list_records(status)})


@app.post("/api/v3/nc/investigacoes", status_code=201, dependencies=[Depends(require_integration_key)])
def nc_investigate(data: Investigation):
    return nc_operation(lambda: {"evento":nc_store().investigate(data)})


@app.post("/api/v3/nc/acoes", status_code=201, dependencies=[Depends(require_integration_key)])
def nc_action_create(data: ActionCreate):
    return nc_operation(lambda: {"evento":nc_store().create_action(data)})


@app.post("/api/v3/nc/acoes/conclusoes", status_code=201, dependencies=[Depends(require_integration_key)])
def nc_action_complete(data: ActionComplete):
    return nc_operation(lambda: {"evento":nc_store().complete_action(data)})


@app.post("/api/v3/nc/transicoes", status_code=201, dependencies=[Depends(require_integration_key)])
def nc_transition(data: NCTransition):
    return nc_operation(lambda: {"evento":nc_store().transition(data)})


@app.get("/api/v3/nc/detalhes", dependencies=[Depends(require_integration_key)])
def nc_details(codigo: Code, ciclo: NCCycle | None = None):
    return nc_operation(lambda: nc_store().details(codigo,ciclo))


@app.get("/api/v3/nc/ferramentas", dependencies=[Depends(require_integration_key)])
def nc_methods(codigo: Code, ciclo: NCCycle | None = None):
    return nc_operation(lambda: method_view(nc_store().details(codigo,ciclo)))


@app.get("/api/v3/nc/historico", dependencies=[Depends(require_integration_key)])
def nc_history(codigo: Code | None = None, before: int | None = Query(None, ge=1, le=9223372036854775807),
               limit: int = Query(100, ge=1, le=100)):
    return nc_operation(lambda: nc_store().history(codigo,before,limit))


@app.get("/api/v3/nc/indicadores", dependencies=[Depends(require_integration_key)])
def nc_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422, "Invalid reference date")
    return nc_operation(lambda: nc_store().indicators(data_referencia))


@app.get("/nao-conformidades", response_class=HTMLResponse, include_in_schema=False)
def nc_dashboard():
    return HTMLResponse(Path(__file__).with_name("nonconformities.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store", "X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer", "X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND08: synthetic internal audits, 5S and document reference revisions.
from app.quality_audits import (
    QualityAuditStore, DocumentRevision, DocumentDecision, DocumentStatus, Revision as SGQRevision,
    AuditPlan, AuditSubmission, AuditDecision, AuditStatus as QualityAuditStatus,
    SGQConflict, SGQMissing,
)


def quality_audit_store():
    path=os.getenv("QUALITYRPA_SGQ_AUDIT_PATH")
    if not path:
        raise HTTPException(503,"SGQ audits disabled")
    resolved=Path(path).resolve()
    for variable in ("QUALITYRPA_HISTORY_PATH","QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH","QUALITYRPA_WORK_ORDERS_PATH",
                     "QUALITYRPA_PURCHASING_PATH","QUALITYRPA_NC_PATH","QUALITYRPA_ADMIN_PATH"):
        other=os.getenv(variable)
        if other and resolved==Path(other).resolve():
            raise HTTPException(503,"SGQ audit path must be separate")
    reject_special_ledger_collision(resolved)
    return QualityAuditStore(resolved)


def quality_audit_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,
            "evidencia_verificada_externamente":False,"conformidade_certificada":False,
            "documento_operacional_liberado":False,"nc_alterada":False})
    except SGQConflict:
        raise HTTPException(409,"Audit, document or review conflict")
    except SGQMissing:
        raise HTTPException(404,"Audit, document or NC not registered")
    except (sqlite3.Error,OSError):
        raise HTTPException(503,"SGQ audit unavailable")


@app.post("/api/v3/sgq/documentos",status_code=201,dependencies=[Depends(require_integration_key)])
def sgq_document_create(data: DocumentRevision):
    return quality_audit_operation(lambda: {"documento":quality_audit_store().document_create(data)})


@app.get("/api/v3/sgq/documentos",dependencies=[Depends(require_integration_key)])
def sgq_document_list(codigo: Code | None = None,status: DocumentStatus | None = None,
                      cursor_codigo: Code | None = None,cursor_revisao: SGQRevision | None = None,
                      limit: int = Query(100,ge=1,le=100)):
    if (cursor_codigo is None)!=(cursor_revisao is None):
        raise HTTPException(422,"Both document cursor fields required")
    cursor=(cursor_codigo,cursor_revisao) if cursor_codigo is not None else None
    return quality_audit_operation(lambda: quality_audit_store().list_documents(codigo,status,cursor,limit))


@app.post("/api/v3/sgq/documentos/decisoes",status_code=201,dependencies=[Depends(require_integration_key)])
def sgq_document_decide(data: DocumentDecision):
    return quality_audit_operation(lambda: {"evento":quality_audit_store().document_decide(data)})


@app.post("/api/v3/sgq/auditorias",status_code=201,dependencies=[Depends(require_integration_key)])
def sgq_audit_create(data: AuditPlan):
    return quality_audit_operation(lambda: {"auditoria":quality_audit_store().audit_create(data)})


@app.get("/api/v3/sgq/auditorias",dependencies=[Depends(require_integration_key)])
def sgq_audit_list(status: QualityAuditStatus | None = None):
    return quality_audit_operation(lambda: {"auditorias":quality_audit_store().list_audits(status)})


@app.get("/api/v3/sgq/auditorias/detalhes",dependencies=[Depends(require_integration_key)])
def sgq_audit_details(codigo: Code):
    return quality_audit_operation(lambda: quality_audit_store().audit_details(codigo))


@app.post("/api/v3/sgq/auditorias/inspecoes",status_code=201,dependencies=[Depends(require_integration_key)])
def sgq_audit_submit(data: AuditSubmission):
    return quality_audit_operation(lambda: {"evento":quality_audit_store().audit_submit(data,lambda: nc_store().list_records())})


@app.post("/api/v3/sgq/auditorias/decisoes",status_code=201,dependencies=[Depends(require_integration_key)])
def sgq_audit_decide(data: AuditDecision):
    return quality_audit_operation(lambda: {"evento":quality_audit_store().audit_decide(data)})


@app.get("/api/v3/sgq/historico",dependencies=[Depends(require_integration_key)])
def sgq_history(entidade: Literal["documento","auditoria"] | None = None,codigo: Code | None = None,
                before: int | None = Query(None,ge=1,le=9223372036854775807),limit: int = Query(100,ge=1,le=100)):
    return quality_audit_operation(lambda: quality_audit_store().history(entidade,codigo,before,limit))


@app.get("/api/v3/sgq/indicadores",dependencies=[Depends(require_integration_key)])
def sgq_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return quality_audit_operation(lambda: quality_audit_store().indicators(data_referencia))


@app.get("/auditorias-qualidade",response_class=HTMLResponse,include_in_schema=False)
def sgq_audit_dashboard():
    return HTMLResponse(Path(__file__).with_name("quality_audits.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND09: isolated synthetic administrative processes and read-only automation reference.
from app.admin_processes import (
    AdminStore, AdminConflict, AdminMissing, Process as AdminProcess,
    Request as AdminRequest, Transition as AdminTransition, State as AdminState,
    OperationID as AdminOperationID, automation_reference,
)

def same_configured_path(path, other):
    if not other:
        return False
    first, second = Path(path).resolve(), Path(other).resolve()
    return first == second or (first.exists() and second.exists() and first.samefile(second))


def reject_special_ledger_collision(path):
    for variable in ("QUALITYRPA_ADMIN_PATH","QUALITYRPA_PROJECTS_PATH","QUALITYRPA_ENGINEERING_PATH","QUALITYRPA_PRODUCTION_PLAN_PATH","QUALITYRPA_LEAN_PATH","QUALITYRPA_WAREHOUSE_PATH","QUALITYRPA_COSTS_PATH","QUALITYRPA_CRM_PATH","QUALITYRPA_RISK_PATH","QUALITYRPA_RESOURCES_PATH","QUALITYRPA_SKILLS_PATH"):
        if same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Demonstration ledgers must be separate")


def admin_store():
    path = os.getenv("QUALITYRPA_ADMIN_PATH")
    if not path:
        raise HTTPException(503,"Administrative processes disabled")
    for variable in ("QUALITYRPA_HISTORY_PATH","QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH","QUALITYRPA_WORK_ORDERS_PATH",
                     "QUALITYRPA_PURCHASING_PATH","QUALITYRPA_NC_PATH","QUALITYRPA_SGQ_AUDIT_PATH","QUALITYRPA_PROJECTS_PATH","QUALITYRPA_ENGINEERING_PATH","QUALITYRPA_PRODUCTION_PLAN_PATH","QUALITYRPA_LEAN_PATH","QUALITYRPA_WAREHOUSE_PATH","QUALITYRPA_COSTS_PATH","QUALITYRPA_CRM_PATH","QUALITYRPA_RISK_PATH","QUALITYRPA_RESOURCES_PATH","QUALITYRPA_SKILLS_PATH"):
        if same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Administrative database must be separate")
    return AdminStore(Path(path).resolve())


def admin_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"automacao_disparada":False,
            "identidades_verificadas":False})
    except AdminConflict:
        raise HTTPException(409,"Administrative process, actor or operation conflict")
    except AdminMissing:
        raise HTTPException(404,"Administrative record or automation reference missing")
    except (sqlite3.Error,OSError):
        raise HTTPException(503,"Administrative service unavailable")


@app.post("/api/v3/administrativo/processos",status_code=201,dependencies=[Depends(require_integration_key)])
def admin_process_create(data: AdminProcess):
    return admin_operation(lambda: {"processo":admin_store().create_process(data)})


@app.get("/api/v3/administrativo/processos",dependencies=[Depends(require_integration_key)])
def admin_process_list():
    return admin_operation(lambda: {"processos":admin_store().processes()})


@app.get("/api/v3/administrativo/mapa",dependencies=[Depends(require_integration_key)])
def admin_process_map(codigo: Code):
    return admin_operation(lambda: {"mapa":admin_store().map(codigo)})


@app.post("/api/v3/administrativo/solicitacoes",status_code=201,dependencies=[Depends(require_integration_key)])
def admin_request_create(data: AdminRequest):
    return admin_operation(lambda: {"solicitacao":admin_store().create_request(data)})


@app.get("/api/v3/administrativo/solicitacoes",dependencies=[Depends(require_integration_key)])
def admin_request_list(status: AdminState | None = None):
    return admin_operation(lambda: {"solicitacoes":admin_store().requests(status)})


@app.get("/api/v3/administrativo/solicitacoes/detalhes",dependencies=[Depends(require_integration_key)])
def admin_request_details(codigo: Code):
    return admin_operation(lambda: {"solicitacao":admin_store().details(codigo)})


@app.post("/api/v3/administrativo/transicoes",status_code=201,dependencies=[Depends(require_integration_key)])
def admin_request_transition(data: AdminTransition):
    return admin_operation(lambda: {"evento":admin_store().transition(data)})


@app.get("/api/v3/administrativo/historico",dependencies=[Depends(require_integration_key)])
def admin_history(codigo: Code,before: int | None = Query(None,ge=1,le=9223372036854775807),
                  limit: int = Query(100,ge=1,le=100)):
    return admin_operation(lambda: admin_store().history(codigo,before,limit))


@app.get("/api/v3/administrativo/indicadores",dependencies=[Depends(require_integration_key)])
def admin_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return admin_operation(lambda: admin_store().indicators(data_referencia))


@app.get("/api/v3/administrativo/automacao",dependencies=[Depends(require_integration_key)])
def admin_automation_preview(codigo: Code, workflow_id: AdminOperationID):
    def read():
        record = admin_store().details(codigo)
        path = os.getenv("QUALITYRPA_AUTOMATION_PATH")
        if not path:
            raise HTTPException(503,"Automation not configured")
        reject_special_ledger_collision(path)
        return {"solicitacao":record["codigo"],"referencia":automation_reference(path,workflow_id),
                "associacao_verificada":False}
    return admin_operation(read)


@app.get("/processos-administrativos",response_class=HTMLResponse,include_in_schema=False)
def admin_dashboard():
    return HTMLResponse(Path(__file__).with_name("admin_processes.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND10: read-only executive report; no DB initialization, operator actions or AI inference.
from app.executive import overview as executive_overview, report_csv as executive_csv
from fastapi.responses import Response as ExecutiveResponse


def executive_report(data_referencia, equipamento, meta_sla, meta_oee, meta_os_atrasadas, meta_estoque_abaixo):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return inventory_response(**executive_overview(data_referencia,equipamento,
        {"sla":meta_sla,"oee":meta_oee,"os_atrasadas":meta_os_atrasadas,"estoque_abaixo":meta_estoque_abaixo}))


@app.get("/api/v3/gestao/resumo",dependencies=[Depends(require_integration_key)])
def executive_summary(data_referencia: DateText, equipamento: Code | None = None,
                      meta_sla: int = Query(90,ge=0,le=100), meta_oee: int = Query(85,ge=0,le=100),
                      meta_os_atrasadas: int = Query(0,ge=0,le=300), meta_estoque_abaixo: int = Query(0,ge=0,le=200)):
    return executive_report(data_referencia,equipamento,meta_sla,meta_oee,meta_os_atrasadas,meta_estoque_abaixo)


@app.get("/api/v3/gestao/relatorio.csv",dependencies=[Depends(require_integration_key)])
def executive_report_download(data_referencia: DateText, equipamento: Code | None = None,
                              meta_sla: int = Query(90,ge=0,le=100), meta_oee: int = Query(85,ge=0,le=100),
                              meta_os_atrasadas: int = Query(0,ge=0,le=300), meta_estoque_abaixo: int = Query(0,ge=0,le=200)):
    report=executive_report(data_referencia,equipamento,meta_sla,meta_oee,meta_os_atrasadas,meta_estoque_abaixo)
    return ExecutiveResponse(executive_csv(report),media_type="text/csv",
                             headers={"Content-Disposition":'attachment; filename="qualityrpa-gestao.csv"'})


@app.get("/gestao-empresarial",response_class=HTMLResponse,include_in_schema=False)
def executive_dashboard():
    return HTMLResponse(Path(__file__).with_name("executive.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND11: isolated demonstration project ledger, methodology and 5W2H.
from app.projects import (
    ProjectStore, ProjectConflict, ProjectMissing, Project as ImprovementProject,
    ActionPlan as ImprovementAction, Change as ImprovementChange, ProjectState,
)


def project_store():
    path=os.getenv("QUALITYRPA_PROJECTS_PATH")
    if not path:
        raise HTTPException(503,"Improvement projects disabled")
    for variable in ("QUALITYRPA_HISTORY_PATH","QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH","QUALITYRPA_WORK_ORDERS_PATH",
                     "QUALITYRPA_PURCHASING_PATH","QUALITYRPA_NC_PATH","QUALITYRPA_SGQ_AUDIT_PATH","QUALITYRPA_ADMIN_PATH","QUALITYRPA_ENGINEERING_PATH","QUALITYRPA_PRODUCTION_PLAN_PATH","QUALITYRPA_LEAN_PATH","QUALITYRPA_WAREHOUSE_PATH","QUALITYRPA_COSTS_PATH","QUALITYRPA_CRM_PATH","QUALITYRPA_RISK_PATH","QUALITYRPA_RESOURCES_PATH","QUALITYRPA_SKILLS_PATH"):
        if same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Project database must be separate")
    return ProjectStore(Path(path).resolve())


def project_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "ganho_financeiro_real":False,"medicao_verificada":False,"automacao_disparada":False})
    except ProjectConflict:
        raise HTTPException(409,"Project, task, phase or declared actor conflict")
    except ProjectMissing:
        raise HTTPException(404,"Project not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Project service unavailable")


@app.post("/api/v3/projetos",status_code=201,dependencies=[Depends(require_integration_key)])
def project_create(data: ImprovementProject):
    return project_operation(lambda: {"projeto":project_store().create_project(data)})


@app.get("/api/v3/projetos",dependencies=[Depends(require_integration_key)])
def project_list(status: ProjectState | None = None):
    return project_operation(lambda: {"projetos":project_store().list_projects(status)})


@app.post("/api/v3/projetos/tarefas",status_code=201,dependencies=[Depends(require_integration_key)])
def project_task(data: ImprovementAction):
    return project_operation(lambda: {"tarefa":project_store().create_task(data)})


@app.get("/api/v3/projetos/detalhes",dependencies=[Depends(require_integration_key)])
def project_details(codigo: Code):
    return project_operation(lambda: project_store().details(codigo))


@app.post("/api/v3/projetos/transicoes",status_code=201,dependencies=[Depends(require_integration_key)])
def project_transition(data: ImprovementChange):
    return project_operation(lambda: {"evento":project_store().change(data)})


@app.get("/api/v3/projetos/historico",dependencies=[Depends(require_integration_key)])
def project_history(codigo: Code,before: int | None = Query(None,ge=1,le=9223372036854775807),
                    limit: int = Query(100,ge=1,le=100)):
    return project_operation(lambda: project_store().history(codigo,before,limit))


@app.get("/api/v3/projetos/indicadores",dependencies=[Depends(require_integration_key)])
def project_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return project_operation(lambda: project_store().indicators(data_referencia))


@app.get("/projetos-melhoria",response_class=HTMLResponse,include_in_schema=False)
def project_dashboard():
    return HTMLResponse(Path(__file__).with_name("projects.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND12: synthetic process engineering, SIPOC and VSM; no executable workflows.
from app.process_engineering import (
    EngineeringStore, ProcessConflict, ProcessMissing, Design as EngineeringDesign,
    Decision as EngineeringDecision, Revision as EngineeringRevision, analyze as analyze_engineering,
)


def engineering_store():
    path=os.getenv("QUALITYRPA_ENGINEERING_PATH")
    if not path:
        raise HTTPException(503,"Process engineering disabled")
    for variable in ("QUALITYRPA_HISTORY_PATH","QUALITYRPA_AUTOMATION_PATH","QUALITYRPA_AI_AUDIT_PATH",
                     "QUALITYRPA_INVENTORY_PATH","QUALITYRPA_ASSETS_PATH","QUALITYRPA_WORK_ORDERS_PATH",
                     "QUALITYRPA_PURCHASING_PATH","QUALITYRPA_NC_PATH","QUALITYRPA_SGQ_AUDIT_PATH",
                     "QUALITYRPA_ADMIN_PATH","QUALITYRPA_PROJECTS_PATH","QUALITYRPA_PRODUCTION_PLAN_PATH","QUALITYRPA_LEAN_PATH","QUALITYRPA_WAREHOUSE_PATH","QUALITYRPA_COSTS_PATH","QUALITYRPA_CRM_PATH","QUALITYRPA_RISK_PATH","QUALITYRPA_RESOURCES_PATH","QUALITYRPA_SKILLS_PATH"):
        if same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Engineering database must be separate")
    return EngineeringStore(Path(path).resolve())


def engineering_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"automacao_disparada":False,
            "identidades_verificadas":False,"medicao_verificada":False,"ganho_financeiro_real":False})
    except ProcessConflict:
        raise HTTPException(409,"Map revision, state or declared actor conflict")
    except ProcessMissing:
        raise HTTPException(404,"Map not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Process engineering unavailable")


@app.post("/api/v3/engenharia-processos/simular",dependencies=[Depends(require_integration_key)])
def engineering_simulation(data: EngineeringDesign):
    return engineering_operation(lambda: {"analise":analyze_engineering(data)})


@app.post("/api/v3/engenharia-processos",status_code=201,dependencies=[Depends(require_integration_key)])
def engineering_create(data: EngineeringDesign):
    return engineering_operation(lambda: {"mapa":engineering_store().create(data)})


@app.get("/api/v3/engenharia-processos",dependencies=[Depends(require_integration_key)])
def engineering_list():
    return engineering_operation(lambda: {"mapas":engineering_store().list()})


@app.get("/api/v3/engenharia-processos/detalhes",dependencies=[Depends(require_integration_key)])
def engineering_detail(codigo: Code,revisao: EngineeringRevision):
    return engineering_operation(lambda: {"mapa":engineering_store().detail(codigo,revisao)})


@app.post("/api/v3/engenharia-processos/decisoes",status_code=201,dependencies=[Depends(require_integration_key)])
def engineering_decision(data: EngineeringDecision):
    return engineering_operation(lambda: {"evento":engineering_store().decision(data)})


@app.get("/api/v3/engenharia-processos/historico",dependencies=[Depends(require_integration_key)])
def engineering_history(codigo: Code,before: int | None = Query(None,ge=1,le=9223372036854775807),
                        limit: int = Query(50,ge=1,le=100)):
    return engineering_operation(lambda: engineering_store().history(codigo,before,limit))


@app.get("/api/v3/engenharia-processos/indicadores",dependencies=[Depends(require_integration_key)])
def engineering_indicators():
    return engineering_operation(lambda: engineering_store().indicators())


@app.get("/engenharia-processos",response_class=HTMLResponse,include_in_schema=False)
def engineering_dashboard():
    return HTMLResponse(Path(__file__).with_name("process_engineering.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND13: finite-capacity synthetic production planning, never machine control.
from app.production_planning import (
    ProductionStore, PlanningConflict, PlanningMissing, Shift as ProductionShift,
    Order as ProductionOrder, Event as ProductionEvent, LEDGER_PATHS as PRODUCTION_LEDGER_PATHS,
    readiness as production_readiness,
)


def production_store():
    path=os.getenv("QUALITYRPA_PRODUCTION_PLAN_PATH")
    if not path:
        raise HTTPException(503,"Production planning disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_PRODUCTION_PLAN_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Production database must be separate")
    return ProductionStore(Path(path).resolve())


def production_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "medicao_verificada":False,"estoque_movimentado":False,"maquina_liberada":False})
    except PlanningConflict:
        raise HTTPException(409,"Shift capacity, state, order or declared actor conflict")
    except PlanningMissing:
        raise HTTPException(404,"Shift or production order not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Production planning unavailable")


@app.post("/api/v3/pcp/turnos",status_code=201,dependencies=[Depends(require_integration_key)])
def production_create_shift(data: ProductionShift):
    return production_operation(lambda: {"turno":production_store().create_shift(data)})


@app.get("/api/v3/pcp/turnos",dependencies=[Depends(require_integration_key)])
def production_shifts():
    return production_operation(lambda: {"turnos":production_store().shifts()})


@app.post("/api/v3/pcp/ordens",status_code=201,dependencies=[Depends(require_integration_key)])
def production_create_order(data: ProductionOrder):
    return production_operation(lambda: {"ordem":production_store().create_order(data)})


@app.get("/api/v3/pcp/detalhes",dependencies=[Depends(require_integration_key)])
def production_shift_details(codigo: Code):
    return production_operation(lambda: production_store().detail(codigo))


@app.get("/api/v3/pcp/prontidao",dependencies=[Depends(require_integration_key)])
def production_readiness_report(codigo: Code):
    def read():
        shift,orders=production_store().readiness_context(codigo)
        return production_readiness(shift,orders)
    return production_operation(read)


@app.post("/api/v3/pcp/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def production_event(data: ProductionEvent):
    return production_operation(lambda: {"evento":production_store().event(data)})


@app.get("/api/v3/pcp/historico",dependencies=[Depends(require_integration_key)])
def production_history(codigo: Code,before: int | None = Query(None,ge=1,le=9223372036854775807),
                       limit: int = Query(50,ge=1,le=100)):
    return production_operation(lambda: production_store().history(codigo,before,limit))


@app.get("/api/v3/pcp/indicadores",dependencies=[Depends(require_integration_key)])
def production_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return production_operation(lambda: production_store().indicators(data_referencia))


@app.get("/pcp",response_class=HTMLResponse,include_in_schema=False)
def production_dashboard():
    return HTMLResponse(Path(__file__).with_name("production_planning.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND14: isolated synthetic Lean studies; no operational authorizations.
from app.lean import LeanStore, LeanConflict, LeanMissing, Study as LeanStudy, Event as LeanEvent


def lean_store():
    path=os.getenv("QUALITYRPA_LEAN_PATH")
    if not path:
        raise HTTPException(503,"Lean studies disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_LEAN_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Lean database must be separate")
    return LeanStore(Path(path).resolve())


def lean_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "medicao_verificada":False,"estoque_movimentado":False,"maquina_liberada":False,"padrao_operacional_autorizado":False})
    except LeanConflict:
        raise HTTPException(409,"Study, revision, state or declared actor conflict")
    except LeanMissing:
        raise HTTPException(404,"Study not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Lean studies unavailable")


@app.post("/api/v3/lean/estudos",status_code=201,dependencies=[Depends(require_integration_key)])
def lean_create(data: LeanStudy):
    return lean_operation(lambda: {"estudo":lean_store().create(data)})


@app.get("/api/v3/lean/estudos",dependencies=[Depends(require_integration_key)])
def lean_list():
    return lean_operation(lambda: {"estudos":lean_store().studies()})


@app.get("/api/v3/lean/detalhes",dependencies=[Depends(require_integration_key)])
def lean_detail(codigo: Code):
    return lean_operation(lambda: lean_store().detail(codigo))


@app.post("/api/v3/lean/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def lean_event(data: LeanEvent):
    return lean_operation(lambda: {"evento":lean_store().event(data)})


@app.get("/api/v3/lean/indicadores",dependencies=[Depends(require_integration_key)])
def lean_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return lean_operation(lambda: lean_store().indicators(data_referencia))


@app.get("/lean",response_class=HTMLResponse,include_in_schema=False)
def lean_dashboard():
    return HTMLResponse(Path(__file__).with_name("lean.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND15: separate synthetic warehouse ledger with read-only upstream context.
from app.warehouse import (WarehouseStore, WarehouseConflict, WarehouseMissing,
    Location as WarehouseLocation, Receipt as WarehouseReceipt, Pick as WarehousePick,
    Transition as WarehouseTransition, CycleCount as WarehouseCount, context as warehouse_context)


def warehouse_store():
    path=os.getenv("QUALITYRPA_WAREHOUSE_PATH")
    if not path:
        raise HTTPException(503,"Warehouse disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_WAREHOUSE_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Warehouse database must be separate")
    return WarehouseStore(Path(path).resolve())


def warehouse_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "estoque_externo_movimentado":False,"erp_alterado":False,"expedicao_real":False,"contagem_verificada":False})
    except WarehouseConflict:
        raise HTTPException(409,"Warehouse capacity, unit, balance, state, date or actor conflict")
    except WarehouseMissing:
        raise HTTPException(404,"Warehouse record not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Warehouse unavailable")


@app.post("/api/v3/logistica/enderecos",status_code=201,dependencies=[Depends(require_integration_key)])
def warehouse_create_location(data: WarehouseLocation):
    return warehouse_operation(lambda: {"endereco":warehouse_store().location(data)})


@app.post("/api/v3/logistica/recebimentos",status_code=201,dependencies=[Depends(require_integration_key)])
def warehouse_receive(data: WarehouseReceipt):
    return warehouse_operation(lambda: {"lote":warehouse_store().receive(data)})


@app.post("/api/v3/logistica/separacoes",status_code=201,dependencies=[Depends(require_integration_key)])
def warehouse_pick(data: WarehousePick):
    return warehouse_operation(lambda: {"separacao":warehouse_store().pick(data)})


@app.post("/api/v3/logistica/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def warehouse_transition(data: WarehouseTransition):
    return warehouse_operation(lambda: {"evento":warehouse_store().transition(data)})


@app.post("/api/v3/logistica/contagens",status_code=201,dependencies=[Depends(require_integration_key)])
def warehouse_count(data: WarehouseCount):
    return warehouse_operation(lambda: {"contagem":warehouse_store().cycle_count(data)})


@app.get("/api/v3/logistica/resumo",dependencies=[Depends(require_integration_key)])
def warehouse_overview():
    return warehouse_operation(lambda: warehouse_store().overview())


@app.get("/api/v3/logistica/rastrear",dependencies=[Depends(require_integration_key)])
def warehouse_trace(lote: Code):
    return warehouse_operation(lambda: warehouse_store().trace(lote))


@app.get("/api/v3/logistica/indicadores",dependencies=[Depends(require_integration_key)])
def warehouse_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return warehouse_operation(lambda: warehouse_store().indicators(data_referencia))


@app.get("/api/v3/logistica/contexto",dependencies=[Depends(require_integration_key)])
def warehouse_upstream_context(material: Code,compra: Code | None = None,ordem: Code | None = None):
    return warehouse_operation(lambda: warehouse_context(material,compra,ordem))


@app.get("/logistica",response_class=HTMLResponse,include_in_schema=False)
def warehouse_dashboard():
    return HTMLResponse(Path(__file__).with_name("warehouse.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND16: synthetic industrial cost estimates; never accounting or payment instructions.
from app.industrial_costs import (CostStore, CostConflict, CostMissing, Study as CostStudy,
    Center as CostCenter, Event as CostEvent, Kind as CostKind, context as cost_context)


def cost_store():
    path=os.getenv("QUALITYRPA_COSTS_PATH")
    if not path:
        raise HTTPException(503,"Industrial costs disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_COSTS_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Cost database must be separate")
    return CostStore(Path(path).resolve())


def cost_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "lancamento_financeiro":False,"pagamento_real":False,"ganho_financeiro_verificado":False,
            "estimativa_contabil_certificada":False,"somente_estimativa":True})
    except CostConflict:
        raise HTTPException(409,"Cost center, study, state or declared actor conflict")
    except CostMissing:
        raise HTTPException(404,"Cost center or study not registered")
    except (OSError,sqlite3.Error):
        raise HTTPException(503,"Industrial costs unavailable")


@app.post("/api/v3/custos/centros",status_code=201,dependencies=[Depends(require_integration_key)])
def cost_create_center(data: CostCenter):
    return cost_operation(lambda: {"centro":cost_store().center(data)})


@app.post("/api/v3/custos/estudos",status_code=201,dependencies=[Depends(require_integration_key)])
def cost_create(data: CostStudy):
    return cost_operation(lambda: {"estudo":cost_store().create(data)})


@app.post("/api/v3/custos/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def cost_event(data: CostEvent):
    return cost_operation(lambda: {"evento":cost_store().event(data)})


@app.get("/api/v3/custos/resumo",dependencies=[Depends(require_integration_key)])
def cost_overview():
    return cost_operation(lambda: cost_store().overview())


@app.get("/api/v3/custos/detalhes",dependencies=[Depends(require_integration_key)])
def cost_detail(codigo: Code):
    return cost_operation(lambda: cost_store().detail(codigo))


@app.get("/api/v3/custos/indicadores",dependencies=[Depends(require_integration_key)])
def cost_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return cost_operation(lambda: cost_store().indicators(data_referencia))


@app.get("/api/v3/custos/contexto",dependencies=[Depends(require_integration_key)])
def cost_upstream_context(tipo: CostKind,codigo: Code):
    return cost_operation(lambda: cost_context(tipo,codigo))


@app.get("/custos-industriais",response_class=HTMLResponse,include_in_schema=False)
def cost_dashboard():
    return HTMLResponse(Path(__file__).with_name("industrial_costs.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND17: synthetic commercial pipeline and after-sales, no external side effects.
from app.commercial import (CommercialStore, CommercialConflict, CommercialMissing, Client as CRMClient,
    Opportunity as CRMOpportunity, CommercialRequest as CRMRequest, Ticket as CRMTicket,
    Event as CRMEvent, Kind as CRMKind, context as crm_context)


def crm_store():
    path=os.getenv("QUALITYRPA_CRM_PATH")
    if not path:
        raise HTTPException(503,"CRM disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_CRM_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"CRM database must be separate")
    return CommercialStore(Path(path).resolve())


def crm_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "venda_real":False,"pedido_externo_criado":False,"faturamento_real":False,"cobranca_real":False,
            "mensagem_enviada":False,"estoque_movimentado":False,"receita_verificada":False})
    except CommercialConflict:
        raise HTTPException(409,"CRM record, date, state or declared actor conflict")
    except CommercialMissing:
        raise HTTPException(404,"CRM record not registered")
    except (OSError,sqlite3.Error,ValueError,KeyError,TypeError):
        raise HTTPException(503,"CRM unavailable")


@app.post("/api/v3/comercial/clientes",status_code=201,dependencies=[Depends(require_integration_key)])
def crm_create_client(data: CRMClient):
    return crm_operation(lambda: {"cliente":crm_store().create(data)})


@app.post("/api/v3/comercial/oportunidades",status_code=201,dependencies=[Depends(require_integration_key)])
def crm_create_opportunity(data: CRMOpportunity):
    return crm_operation(lambda: {"oportunidade":crm_store().create(data)})


@app.post("/api/v3/comercial/pedidos",status_code=201,dependencies=[Depends(require_integration_key)])
def crm_create_request(data: CRMRequest):
    return crm_operation(lambda: {"pedido":crm_store().create(data)})


@app.post("/api/v3/comercial/atendimentos",status_code=201,dependencies=[Depends(require_integration_key)])
def crm_create_ticket(data: CRMTicket):
    return crm_operation(lambda: {"atendimento":crm_store().create(data)})


@app.post("/api/v3/comercial/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def crm_event(data: CRMEvent):
    return crm_operation(lambda: {"evento":crm_store().event(data)})


@app.get("/api/v3/comercial/resumo",dependencies=[Depends(require_integration_key)])
def crm_overview():
    return crm_operation(lambda: crm_store().overview())


@app.get("/api/v3/comercial/detalhes",dependencies=[Depends(require_integration_key)])
def crm_detail(tipo: CRMKind,codigo: Code):
    return crm_operation(lambda: crm_store().detail(tipo,codigo))


@app.get("/api/v3/comercial/indicadores",dependencies=[Depends(require_integration_key)])
def crm_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return crm_operation(lambda: crm_store().indicators(data_referencia))


@app.get("/api/v3/comercial/contexto",dependencies=[Depends(require_integration_key)])
def crm_upstream(ordem: Code | None=None,separacao: Code | None=None):
    return crm_operation(lambda: crm_context(ordem,separacao))


@app.get("/comercial",response_class=HTMLResponse,include_in_schema=False)
def crm_dashboard():
    return HTMLResponse(Path(__file__).with_name("commercial.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})


# IND18: scenario-based governance; no emergency, industrial or IT actions.
from typing import Literal
from app.risk_management import (RiskStore, RiskConflict, RiskMissing, Risk as RiskCreate,
    Mitigation as RiskMitigation, Incident as RiskIncident, Continuity as RiskContinuity,
    Event as RiskEvent, Kind as RiskKind, context as risk_context)


def risk_store():
    path=os.getenv("QUALITYRPA_RISK_PATH")
    if not path:
        raise HTTPException(503,"Risk ledger disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_RISK_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Risk database must be separate")
    return RiskStore(Path(path).resolve())


def risk_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "controle_verificado":False,"risco_real_certificado":False,"contingencia_acionada":False,
            "incidente_real_encerrado":False,"restauracao_real_executada":False,"seguranca_operacional_autorizada":False})
    except RiskConflict:
        raise HTTPException(409,"Risk record, date, state or declared actor conflict")
    except RiskMissing:
        raise HTTPException(404,"Risk record not registered")
    except (OSError,sqlite3.Error,ValueError,KeyError,TypeError):
        raise HTTPException(503,"Risk ledger unavailable")


@app.post("/api/v3/riscos/registros",status_code=201,dependencies=[Depends(require_integration_key)])
def risk_create(data: RiskCreate):
    return risk_operation(lambda: {"risco":risk_store().create(data)})


@app.post("/api/v3/riscos/mitigacoes",status_code=201,dependencies=[Depends(require_integration_key)])
def risk_mitigation(data: RiskMitigation):
    return risk_operation(lambda: {"mitigacao":risk_store().create(data)})


@app.post("/api/v3/riscos/incidentes",status_code=201,dependencies=[Depends(require_integration_key)])
def risk_incident(data: RiskIncident):
    return risk_operation(lambda: {"incidente":risk_store().create(data)})


@app.post("/api/v3/riscos/continuidade",status_code=201,dependencies=[Depends(require_integration_key)])
def risk_continuity(data: RiskContinuity):
    return risk_operation(lambda: {"continuidade":risk_store().create(data)})


@app.post("/api/v3/riscos/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def risk_event(data: RiskEvent):
    return risk_operation(lambda: {"evento":risk_store().event(data)})


@app.get("/api/v3/riscos/resumo",dependencies=[Depends(require_integration_key)])
def risk_overview():
    return risk_operation(lambda: risk_store().overview())


@app.get("/api/v3/riscos/detalhes",dependencies=[Depends(require_integration_key)])
def risk_detail(tipo: RiskKind,codigo: Code):
    return risk_operation(lambda: risk_store().detail(tipo,codigo))


@app.get("/api/v3/riscos/indicadores",dependencies=[Depends(require_integration_key)])
def risk_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return risk_operation(lambda: risk_store().indicators(data_referencia))


@app.get("/api/v3/riscos/contexto",dependencies=[Depends(require_integration_key)])
def risk_upstream(tipo: Literal["producao","manutencao","qualidade"],codigo: Code):
    return risk_operation(lambda: risk_context(tipo,codigo))


@app.get("/riscos",response_class=HTMLResponse,include_in_schema=False)
def risk_dashboard():
    return HTMLResponse(Path(__file__).with_name("risk_management.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND19: declared environmental scenarios; no metering, operational or compliance actions.
from app.sustainability import (ResourceStore, ResourceConflict, ResourceMissing,
    Study as ResourceStudy, Event as ResourceEvent, ContextKind as ResourceContextKind,
    context as resource_context)


def resource_store():
    path=os.getenv("QUALITYRPA_RESOURCES_PATH")
    if not path:
        raise HTTPException(503,"Resource ledger disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_RESOURCES_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Resource database must be separate")
    return ResourceStore(Path(path).resolve())


def resource_operation(operation):
    try:
        return inventory_response(**{**operation(),"execucao_operacional":False,"identidades_verificadas":False,
            "medicao_real_verificada":False,"inventario_emissoes_certificado":False,"conformidade_ambiental_certificada":False,
            "economia_real_verificada":False,"lancamento_financeiro":False,"equipamento_controlado":False})
    except ResourceConflict:
        raise HTTPException(409,"Resource study, date, state or declared actor conflict")
    except ResourceMissing:
        raise HTTPException(404,"Resource study not registered")
    except (OSError,sqlite3.Error,ValueError,KeyError,TypeError):
        raise HTTPException(503,"Resource ledger unavailable")


@app.post("/api/v3/sustentabilidade/estudos",status_code=201,dependencies=[Depends(require_integration_key)])
def resource_create(data: ResourceStudy):
    return resource_operation(lambda: {"estudo":resource_store().create(data)})


@app.post("/api/v3/sustentabilidade/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def resource_event(data: ResourceEvent):
    return resource_operation(lambda: {"evento":resource_store().event(data)})


@app.get("/api/v3/sustentabilidade/resumo",dependencies=[Depends(require_integration_key)])
def resource_overview():
    return resource_operation(lambda: resource_store().overview())


@app.get("/api/v3/sustentabilidade/detalhes",dependencies=[Depends(require_integration_key)])
def resource_detail(codigo: Code):
    return resource_operation(lambda: resource_store().detail(codigo))


@app.get("/api/v3/sustentabilidade/indicadores",dependencies=[Depends(require_integration_key)])
def resource_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return resource_operation(lambda: resource_store().indicators(data_referencia))


@app.get("/api/v3/sustentabilidade/contexto",dependencies=[Depends(require_integration_key)])
def resource_upstream(tipo: ResourceContextKind,codigo: Code):
    return resource_operation(lambda: resource_context(tipo,codigo))


@app.get("/sustentabilidade",response_class=HTMLResponse,include_in_schema=False)
def resource_dashboard():
    return HTMLResponse(Path(__file__).with_name("sustainability.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})

# IND20: role and learning scenarios only; no personnel decisions or operating clearance.
from app.competencies import (SkillStore, SkillConflict, SkillMissing, Role as SkillRole,
    Assessment as SkillAssessment, Plan as SkillPlan, Event as SkillEvent,
    Kind as SkillKind, ContextKind as SkillContextKind, context as skill_context)


def skill_store():
    path=os.getenv("QUALITYRPA_SKILLS_PATH")
    if not path:
        raise HTTPException(503,"Skill ledger disabled")
    for variable in PRODUCTION_LEDGER_PATHS:
        if variable!="QUALITYRPA_SKILLS_PATH" and same_configured_path(path,os.getenv(variable)):
            raise HTTPException(503,"Skill database must be separate")
    return SkillStore(Path(path).resolve())


def skill_operation(operation):
    try:
        return inventory_response(**{**operation(),"identidades_verificadas":False,"execucao_operacional":False,
            "qualificacao_real_certificada":False,"treinamento_real_verificado":False,"decisao_trabalhista":False,
            "autorizacao_operacional":False,"perfil_real_avaliado":False,"competencia_atualizada_automaticamente":False})
    except SkillConflict:
        raise HTTPException(409,"Skill record, date, state or declared actor conflict")
    except SkillMissing:
        raise HTTPException(404,"Skill record not registered")
    except (OSError,sqlite3.Error,ValueError,KeyError,TypeError):
        raise HTTPException(503,"Skill ledger unavailable")


@app.post("/api/v3/competencias/funcoes",status_code=201,dependencies=[Depends(require_integration_key)])
def skill_role(data: SkillRole):
    return skill_operation(lambda: {"funcao":skill_store().create(data)})


@app.post("/api/v3/competencias/avaliacoes",status_code=201,dependencies=[Depends(require_integration_key)])
def skill_assessment(data: SkillAssessment):
    return skill_operation(lambda: {"avaliacao":skill_store().create(data)})


@app.post("/api/v3/competencias/planos",status_code=201,dependencies=[Depends(require_integration_key)])
def skill_plan(data: SkillPlan):
    return skill_operation(lambda: {"plano":skill_store().create(data)})


@app.post("/api/v3/competencias/eventos",status_code=201,dependencies=[Depends(require_integration_key)])
def skill_event(data: SkillEvent):
    return skill_operation(lambda: {"evento":skill_store().event(data)})


@app.get("/api/v3/competencias/resumo",dependencies=[Depends(require_integration_key)])
def skill_overview():
    return skill_operation(lambda: skill_store().overview())


@app.get("/api/v3/competencias/detalhes",dependencies=[Depends(require_integration_key)])
def skill_detail(tipo: SkillKind,codigo: Code):
    return skill_operation(lambda: skill_store().detail(tipo,codigo))


@app.get("/api/v3/competencias/matriz",dependencies=[Depends(require_integration_key)])
def skill_matrix(codigo: Code,data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return skill_operation(lambda: skill_store().matrix(codigo,data_referencia))


@app.get("/api/v3/competencias/indicadores",dependencies=[Depends(require_integration_key)])
def skill_indicators(data_referencia: DateText):
    try:
        checked_date(data_referencia)
    except ValueError:
        raise HTTPException(422,"Invalid reference date")
    return skill_operation(lambda: skill_store().indicators(data_referencia))


@app.get("/api/v3/competencias/contexto",dependencies=[Depends(require_integration_key)])
def skill_upstream(tipo: SkillContextKind,codigo: Code):
    return skill_operation(lambda: skill_context(tipo,codigo))


@app.get("/competencias",response_class=HTMLResponse,include_in_schema=False)
def skill_dashboard():
    return HTMLResponse(Path(__file__).with_name("competencies.html").read_text(encoding="utf-8"),
                        headers={"Cache-Control":"no-store","X-Content-Type-Options":"nosniff",
                                 "Referrer-Policy":"no-referrer","X-Frame-Options":"DENY",
                                 "Content-Security-Policy":DASHBOARD_CSP})
