from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
KEY = "synthetic-test-key-not-for-production"
DATA = {"setor": "Qualidade", "tipo_ocorrencia": "Registro",
        "descricao": "Material fora da especificacao"}
URL = "/api/v2/triagem"

def test_disabled(monkeypatch):
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY", raising=False)
    assert client.post(URL, json=DATA).status_code == 503

def test_missing_key(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    assert client.post(URL, json=DATA).status_code == 401

def test_wrong_key(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    assert client.post(URL, json=DATA, headers={"X-API-Key": "wrong"}).status_code == 401

def test_authorized(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    response = client.post(URL, json=DATA, headers={"X-API-Key": KEY})
    assert response.status_code == 200
    assert response.json()["prioridade"] == "alta"
    assert response.json()["aprovacao_humana"] is True

def test_invalid_payload(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    assert client.post(URL, json={}, headers={"X-API-Key": KEY}).status_code == 422

def test_legacy_health(monkeypatch):
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY", raising=False)
    assert client.get("/health").status_code == 200
