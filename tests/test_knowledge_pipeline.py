import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.knowledge_base import KnowledgeQuery
from app.knowledge_pipeline import retrieve_context

@pytest.mark.parametrize("query,source",[("MTBF MTTR","KB-001"),("OEE","KB-002"),("FMEA","KB-003")])
def test_rank(query,source):
    result = retrieve_context(KnowledgeQuery(consulta=query, limite=1))
    assert len(result["fontes"]) == 1
    assert result["fontes"][0]["fonte"] == source
    assert result["fontes"][0]["metodos"] == ["lexical","vetorial"]
    assert result["geracao_llm"] is False

def test_no_evidence():
    assert retrieve_context(KnowledgeQuery(consulta="xyzzyplugh"))["fontes"] == []

def test_api(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",key)
    client = TestClient(app)
    url = "/api/v2/conhecimento/hibrido"
    assert client.post(url,json={"consulta":"OEE"}).status_code == 401
    r = client.post(url,json={"consulta":"OEE"},headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["execucao_autonoma"] is False
    assert client.post(url,json={"consulta":"OEE","limite":99},headers={"X-API-Key":key}).status_code == 422

def test_dashboard():
    assert 'value="hibrido"' in TestClient(app).get("/conhecimento").text
