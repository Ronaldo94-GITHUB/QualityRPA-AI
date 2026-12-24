from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_dashboard():
    r = client.get("/erp")
    assert r.status_code == 200
    assert "erp-form" in r.text
    assert r.headers["cache-control"] == "no-store"
    assert 'href="/erp"' in client.get("/dashboard").text

def test_agent(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    data = {"sistema":"sap","operacao":"material","referencia":"DEMO-001"}
    assert client.post("/api/v2/agentes/erp", json=data).status_code == 401
    r = client.post("/api/v2/agentes/erp", json=data, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["execucao_autonoma"] is False
    assert r.json()["simulacao"]["conexao_externa"] is False
