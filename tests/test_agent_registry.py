import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

@pytest.mark.parametrize("agent", ["documental", "auditoria", "processos", "seguranca"])
def test_dispatch(monkeypatch, agent):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    data = {"agente":agent,"contexto":"NOTA FISCAL"}
    assert client.post("/api/v2/agentes/consultar", json=data).status_code == 401
    r = client.post("/api/v2/agentes/consultar", json=data, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["agente"] == agent
    assert r.json()["revisao_humana"] is True
    assert r.json()["execucao_autonoma"] is False
    assert r.json()["conexao_externa"] is False

def test_unknown_agent(monkeypatch):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    assert client.post("/api/v2/agentes/consultar", json={"agente":"unknown","contexto":"synthetic"}, headers={"X-API-Key":key}).status_code == 422
