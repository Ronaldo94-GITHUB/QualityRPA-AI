import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
KEY = "synthetic-quality-http-test-key-123456"
CASES = [
    ("fmea", {"severidade":8,"ocorrencia":4,"deteccao":5}),
    ("5w2h", {k:"Teste" for k in ("o_que","por_que","onde","quando","quem","como","quanto")}),
    ("pdca", {"planejar":"Teste"}),
    ("8d", {"d1_equipe":"Equipe","d2_problema":"Teste"}),
    ("ishikawa", {"problema":"Teste"}),
    ("5porques", {"problema":"Teste","respostas":["Hipotese"]}),
    ("dmaic", {"definir":"Teste"}),
    ("pareto", {"counts":{"A":80,"B":20}}),
    ("estatistica", {"values":[9,10,11],"lsl":7,"usl":13}),
]

@pytest.mark.parametrize("route,payload", CASES)
def test_quality_route(monkeypatch,route,payload):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    url = "/api/v2/qualidade/" + route
    assert client.post(url,json=payload).status_code == 401
    assert client.post(url,json=payload,headers={"X-API-Key":"wrong"}).status_code == 401
    response = client.post(url,json=payload,headers={"X-API-Key":KEY})
    assert response.status_code == 200
    assert response.json()["revisao_humana"] is True
    assert response.json().get("acao_autorizada",False) is False

@pytest.mark.parametrize("route,payload", [
    ("fmea",{"severidade":0,"ocorrencia":4,"deteccao":5}),
    ("pareto",{"counts":{"A":0}}),
    ("estatistica",{"values":[1,2],"lsl":3,"usl":2}),
])
def test_invalid_quality_request(monkeypatch,route,payload):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    assert client.post("/api/v2/qualidade/"+route,json=payload,
                       headers={"X-API-Key":KEY}).status_code == 422

@pytest.mark.parametrize("route,payload", CASES)
def test_disabled_quality_route(monkeypatch,route,payload):
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY",raising=False)
    assert client.post("/api/v2/qualidade/"+route,json=payload).status_code == 503
