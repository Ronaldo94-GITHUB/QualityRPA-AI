import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

@pytest.mark.parametrize("system", ["sap", "totvs", "infor_m3"])
def test_preview(monkeypatch, system):
    key = "x"*48
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    data = {"sistema":system,"operacao":"material","referencia":"DEMO-001"}
    assert client.post("/api/v2/erp/simular", json=data).status_code == 401
    r = client.post("/api/v2/erp/simular", json=data, headers={"X-API-Key":key})
    assert r.status_code == 200
    assert r.json()["gravacao_externa"] is False
    assert r.json()["acao_autorizada"] is False
