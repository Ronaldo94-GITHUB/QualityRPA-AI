import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.mark.parametrize("marker",["SLA de revisão","exclui cancelados e pendentes","America/Sao_Paulo","displayValues(r)","Fluxo de processo","BPMN simplificada","Nenhuma decisão autoriza execução operacional","CSV em UTC"])
def test_professional_ui(marker):
    response=TestClient(app).get("/automacao")
    assert response.status_code==200
    assert marker in response.text
