import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.knowledge_base import KnowledgeQuery
from app.knowledge_vectors import retrieve_vectors

@pytest.mark.parametrize("query,source",[("MTBF MTTR","KB-001"),("OEE","KB-002"),("FMEA","KB-003"),("segurança","KB-008")])
def test_rank(query,source):
    result = retrieve_vectors(KnowledgeQuery(consulta=query))
    assert result["fontes"][0]["fonte"] == source
    assert all(0 < x["similaridade"] <= 1 for x in result["fontes"])
    assert result["embeddings_neurais"] is False

def test_unknown():
    assert retrieve_vectors(KnowledgeQuery(consulta="xyzzyplugh"))["fontes"] == []

def test_api(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",key)
    client = TestClient(app)
    url = "/api/v2/conhecimento/vetores"
    assert client.post(url,json={"consulta":"OEE"}).status_code == 401
    r = client.post(url,json={"consulta":"OEE"},headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["execucao_autonoma"] is False
    assert client.post(url,json={"consulta":"OEE","limite":99},headers={"X-API-Key":key}).status_code == 422
