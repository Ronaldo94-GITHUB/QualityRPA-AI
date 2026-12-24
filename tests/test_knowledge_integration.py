from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_dashboard():
    r = client.get("/conhecimento")
    assert r.status_code == 200
    assert 'id="knowledge-form"' in r.text
    assert r.headers["cache-control"] == "no-store"
    assert 'href="/conhecimento"' in client.get("/dashboard").text

def test_workflow_evidence(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    monkeypatch.setenv("QUALITYRPA_ALLOWED_WORKFLOWS", "industrial")
    r = client.post("/api/v2/agentes/orquestrar", json={"fluxo":"industrial","contexto":"MTBF MTTR"}, headers={"X-API-Key":key})
    assert r.status_code == 200
    body = r.json()
    assert body["conhecimento"]["fontes"][0]["fonte"] == "KB-001"
    assert body["geracao_llm"] is False
    assert body["acao_autorizada"] is False

def test_workflow_no_evidence(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    monkeypatch.setenv("QUALITYRPA_ALLOWED_WORKFLOWS", "industrial")
    r = client.post("/api/v2/agentes/orquestrar", json={"fluxo":"industrial","contexto":"xyzzyplugh"}, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["conhecimento"]["fontes"] == []
