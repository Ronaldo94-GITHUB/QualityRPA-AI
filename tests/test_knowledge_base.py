import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.knowledge_base import KnowledgeQuery, retrieve

client = TestClient(app)

@pytest.mark.parametrize("query,source", [("MTBF MTTR","KB-001"),("OEE","KB-002"),("FMEA","KB-003"),("PDCA","KB-004"),("segurança","KB-008")])
def test_retrieval(query, source):
    result = retrieve(KnowledgeQuery(consulta=query))
    assert result["fontes"][0]["fonte"] == source
    assert result["revisao_humana"] is True

def test_no_evidence():
    result = retrieve(KnowledgeQuery(consulta="xyzzyplugh"))
    assert result["fontes"] == []
    assert result["evidencia_encontrada"] is False

def test_api(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    data = {"consulta":"MTBF"}
    assert client.post("/api/v2/conhecimento/consultar", json=data).status_code == 401
    r = client.post("/api/v2/conhecimento/consultar", json=data, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["conexao_externa"] is False
    assert r.json()["execucao_autonoma"] is False

def test_invalid(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    assert client.post("/api/v2/conhecimento/consultar", json={"consulta":"MTBF","limite":99}, headers={"X-API-Key":key}).status_code == 422
