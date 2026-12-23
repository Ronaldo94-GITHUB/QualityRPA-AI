import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
KEY = "synthetic-industrial-http-key-123456"
CASES = [
    ("producao", dict(planned_minutes=480,running_minutes=420,ideal_cycle_minutes=1,total_units=400,good_units=380,scrap_units=20), "oee_pct", 380/480*100),
    ("manutencao", dict(operating_hours=100,failures=4,completed_repairs=3,repair_hours=6), "mtbf_hours", 25),
]

@pytest.mark.parametrize("route,payload,metric,expected", CASES)
def test_industrial_authorized(monkeypatch,route,payload,metric,expected):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    response = client.post("/api/v2/industrial/"+route,json=payload,headers={"X-API-Key":KEY})
    assert response.status_code == 200
    assert response.json()[metric] == pytest.approx(expected)
    assert response.json()["review_required"] is True

@pytest.mark.parametrize("route,payload,metric,expected", CASES)
@pytest.mark.parametrize("key", [None,"wrong"])
def test_industrial_unauthorized(monkeypatch,route,payload,metric,expected,key):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    headers = {"X-API-Key":key} if key else {}
    assert client.post("/api/v2/industrial/"+route,json=payload,headers=headers).status_code == 401

@pytest.mark.parametrize("route,payload,metric,expected", CASES)
def test_industrial_disabled(monkeypatch,route,payload,metric,expected):
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY",raising=False)
    assert client.post("/api/v2/industrial/"+route,json=payload).status_code == 503

@pytest.mark.parametrize("route,payload,metric,expected", CASES)
def test_industrial_invalid(monkeypatch,route,payload,metric,expected):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    assert client.post("/api/v2/industrial/"+route,json=payload | {"unexpected":True},headers={"X-API-Key":KEY}).status_code == 422
