from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_dashboard():
    r = client.get("/documentos")
    assert r.status_code == 200
    assert "document-form" in r.text
    assert r.headers["cache-control"] == "no-store"
    assert "localStorage" not in r.text

def test_agent(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    payload = {"text":"ORDEM DE SERVIÇO"}
    assert client.post("/api/v2/agentes/documental", json=payload).status_code == 401
    r = client.post("/api/v2/agentes/documental", json=payload, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["analise"]["tipo"] == "ordem_servico"
    assert r.json()["execucao_autonoma"] is False
