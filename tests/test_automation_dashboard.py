import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.mark.parametrize("marker",["Automation Center","Criar processo","Consultar","Aprovar (simulação)","Rejeitar","Cancelar","Atualizar indicadores","/api/v2/automacao"])
def test_dashboard_controls(marker):
    response=TestClient(app).get("/automacao")
    assert response.status_code==200
    assert marker in response.text

def test_dashboard_security():
    response=TestClient(app).get("/automacao")
    assert response.headers["cache-control"]=="no-store"
    assert response.headers["x-frame-options"]=="DENY"
    assert "connect-src 'self'" in response.headers["content-security-policy"]

def test_navigation():
    assert 'href="/automacao"' in TestClient(app).get("/dashboard").text
