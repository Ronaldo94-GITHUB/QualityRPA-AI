from fastapi import FastAPI
from pydantic import BaseModel, EmailStr, Field, ConfigDict

from app.processor import processar_ocorrencia

app = FastAPI(
    title="QualityRPA AI",
    version="1.0.0",
    description="Automacao de ocorrencias de qualidade"
)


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
