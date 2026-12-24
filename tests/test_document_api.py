from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
KEY = "synthetic-test-key-" + "x"*32

def test_document_auth(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    assert client.post("/api/v2/documentos/analisar", json={"text":"NOTA FISCAL"}).status_code == 401

def test_document_analysis(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    response = client.post("/api/v2/documentos/analisar", headers={"X-API-Key":KEY}, json={"text":"NOTA FISCAL\nNumero: 123"})
    assert response.status_code == 200
    assert response.json()["campos_candidatos"]["numero"] == "123"
    assert response.json()["acao_autorizada"] is False

def test_ocr_disabled(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    monkeypatch.delenv("QUALITYRPA_OCR_ENABLED", raising=False)
    response = client.post("/api/v2/documentos/ocr", headers={"X-API-Key":KEY}, json={"image_base64":"A"*44})
    assert response.status_code == 503

def test_invalid_base64(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", KEY)
    monkeypatch.setenv("QUALITYRPA_OCR_ENABLED", "true")
    response = client.post("/api/v2/documentos/ocr", headers={"X-API-Key":KEY}, json={"image_base64":"!"*44})
    assert response.status_code == 422
