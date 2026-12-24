from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_dashboard():
    r = client.get("/orquestrador")
    assert r.status_code == 200
    assert 'id="workflow-form"' in r.text
    assert r.headers["cache-control"] == "no-store"
    assert 'href="/orquestrador"' in client.get("/dashboard").text

def test_disabled_workflow(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    monkeypatch.setenv("QUALITYRPA_ALLOWED_WORKFLOWS", "documental")
    headers = {"X-API-Key":key}
    data = {"fluxo":"industrial","contexto":"Exemplo sintetico"}
    assert client.post("/api/v2/agentes/orquestrar", json=data, headers=headers).status_code == 403
    data["fluxo"] = "documental"
    assert client.post("/api/v2/agentes/orquestrar", json=data, headers=headers).status_code == 200
