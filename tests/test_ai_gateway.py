import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.knowledge_base import KnowledgeQuery
from app.ai_gateway import answer_query

class BrokenProvider:
    def answer(self, sources):
        raise RuntimeError("synthetic failure")

class InvalidProvider:
    def answer(self, sources):
        return " "

class DemoProvider:
    def answer(self, sources):
        assert sources[0][0] == "KB-002"
        return "Resposta simulada"

def test_local():
    result = answer_query(KnowledgeQuery(consulta="OEE"))
    assert "[KB-002]" in result["resposta"]
    assert result["metodo"] == "extrativo_local"
    assert result["acao_autorizada"] is False

def test_abstention():
    result = answer_query(KnowledgeQuery(consulta="xyzzyplugh"), BrokenProvider())
    assert result["fontes"] == []
    assert result["metodo"] == "sem_evidencia"
    assert result["fallback"] is False

@pytest.mark.parametrize("provider", [BrokenProvider(), InvalidProvider()])
def test_fallback(provider):
    result = answer_query(KnowledgeQuery(consulta="OEE"), provider)
    assert result["fallback"] is True
    assert "[KB-002]" in result["resposta"]

def test_injected_provider():
    result = answer_query(KnowledgeQuery(consulta="OEE"), DemoProvider())
    assert result["resposta"] == "Resposta simulada"
    assert result["verificado"] is False
    assert result["revisao_humana"] is True

def test_api(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",key)
    client = TestClient(app)
    url = "/api/v2/ia/consultar"
    assert client.post(url,json={"consulta":"OEE"}).status_code == 401
    r = client.post(url,json={"consulta":"OEE"},headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["conexao_externa"] is False
    assert r.json()["geracao_llm"] is False
    assert client.post(url,json={"consulta":"OEE","limite":99},headers={"X-API-Key":key}).status_code == 422
