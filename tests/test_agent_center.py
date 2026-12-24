import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_center():
    r = client.get("/agentes")
    assert r.status_code == 200
    assert "agent-form" in r.text
    assert r.headers["cache-control"] == "no-store"
    assert 'href="/agentes"' in client.get("/dashboard").text

@pytest.mark.parametrize("agent", ["manutencao", "dados", "rpa"])
def test_new_agents(monkeypatch, agent):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    r = client.post("/api/v2/agentes/consultar", json={"agente":agent,"contexto":"Exemplo sintetico"}, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["execucao_autonoma"] is False
    assert r.json()["revisao_humana"] is True
