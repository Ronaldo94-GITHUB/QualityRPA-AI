import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

@pytest.mark.parametrize("flow,expected", [
    ("industrial", ["manutencao","dados","processos","seguranca"]),
    ("documental", ["documental","auditoria","seguranca"]),
    ("automacao", ["rpa","processos","auditoria","seguranca"]),
])
def test_workflow(monkeypatch, flow, expected):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    data = {"fluxo":flow,"contexto":"Exemplo sintetico"}
    assert client.post("/api/v2/agentes/orquestrar", json=data).status_code == 401
    r = client.post("/api/v2/agentes/orquestrar", json=data, headers={"X-API-Key":key})
    assert r.status_code == 200
    body = r.json()
    assert [x["agente"] for x in body["resultados"]] == expected
    assert body["revisao_humana"] is True
    assert body["acao_autorizada"] is False
    assert body["execucao_autonoma"] is False

@pytest.mark.parametrize("data", [
    {"fluxo":"unknown","contexto":"Exemplo sintetico"},
    {"fluxo":"industrial","contexto":"x"},
    {"fluxo":"industrial","contexto":"Exemplo sintetico","execute":True},
])
def test_invalid(monkeypatch, data):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    assert client.post("/api/v2/agentes/orquestrar", json=data, headers={"X-API-Key":key}).status_code == 422
