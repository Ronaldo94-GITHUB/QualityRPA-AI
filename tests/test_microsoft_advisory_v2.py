import json
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.main import app

SPEC = json.loads((Path(__file__).resolve().parents[1] / "integrations/microsoft/connector.advisory-v2.swagger.json").read_text(encoding="utf-8"))
PATHS = ["/api/v2/triagem", "/api/v2/agentes/qualidade"]
PAYLOAD = {"setor":"Producao","tipo_ocorrencia":"Defeito","descricao":"Defeito em material sintetico"}

def test_connector_security():
    assert SPEC["schemes"] == ["https"]
    assert "host" not in SPEC
    assert SPEC["securityDefinitions"]["integrationKey"]["name"] == "X-API-Key"
    assert set(SPEC["paths"]) == set(PATHS)
    assert len({SPEC["paths"][p]["post"]["operationId"] for p in PATHS}) == 2

@pytest.mark.parametrize("path", PATHS)
def test_advisory_http(path, monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", "x"*48)
    client = TestClient(app)
    assert client.post(path,json=PAYLOAD).status_code == 401
    headers = {"X-API-Key":"x"*48}
    assert client.post(path,json={},headers=headers).status_code == 422
    response = client.post(path,json=PAYLOAD,headers=headers)
    assert response.status_code == 200
    result = response.json()
    op = SPEC["paths"][path]["post"]
    assert op["security"] == [{"integrationKey":[]}]
    definition = op["responses"]["200"]["schema"]["$ref"].split("/")[-1]
    assert set(SPEC["definitions"][definition]["required"]) <= set(result)
    assert result["aprovacao_humana"] is True
    if path.endswith("qualidade"):
        assert result["execucao_autonoma"] is False
        assert result["triagem"]["aprovacao_humana"] is True

@pytest.mark.parametrize("path", PATHS)
def test_missing_configuration(path, monkeypatch):
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY",raising=False)
    assert TestClient(app).post(path,json=PAYLOAD).status_code == 503
