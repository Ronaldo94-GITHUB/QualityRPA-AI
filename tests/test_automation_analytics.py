import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.mark.parametrize("marker",["CSV para Excel","sep=;","automation-excel.csv","automation-history.csv","Taxa de encerramento","Aprovação sobre o total","Taxa de expiração","analytics(data.estados)"])
def test_analytics_ui(marker):
    response=TestClient(app).get("/automacao")
    assert response.status_code==200
    assert marker in response.text
