import pytest
from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)
URL = "/api/v2/agentes/qualidade"
KEY = "synthetic-agent-test-key-only-123456"
DATA = {"setor": "Qualidade", "tipo_ocorrencia": "Registro", "descricao": "Acidente registrado"}

@pytest.mark.parametrize("key,header,status", [(None,None,503),(KEY,None,401),(KEY,"wrong",401),(KEY,KEY,200)])
def test_agent_boundary(monkeypatch,key,header,status):
    if key is None:
        monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY", raising=False)
    else:
        monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",key)
    response = client.post(URL,json=DATA,headers={"X-API-Key":header} if header else {})
    assert response.status_code == status
    if status == 200:
        assert response.json()["aprovacao_humana"] is True
        assert response.json()["execucao_autonoma"] is False
        assert response.json()["triagem"]["prioridade"] == "critica"

def test_agent_invalid_input(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY",KEY)
    assert client.post(URL,json={},headers={"X-API-Key":KEY}).status_code == 422
