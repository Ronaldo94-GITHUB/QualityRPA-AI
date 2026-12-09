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
