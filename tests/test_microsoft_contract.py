import json
from pathlib import Path
from fastapi.testclient import TestClient
from app.main import app

SPEC = json.loads((Path(__file__).resolve().parents[1] /
    "integrations/microsoft/connector.swagger.json").read_text(encoding="utf-8"))
PATH = "/api/v2/triagem"
CLIENT = TestClient(app)

def test_operation_matches_api():
    operation = SPEC["paths"][PATH]["post"]
    actual = app.openapi()["paths"][PATH]["post"]
    assert operation["operationId"] == actual["operationId"]

def test_connector_authentication():
    security = SPEC["securityDefinitions"]["integrationKey"]
    assert security == {"type": "apiKey", "name": "X-API-Key", "in": "header"}
    assert SPEC["paths"][PATH]["post"]["security"] == [{"integrationKey": []}]

def test_connector_input_matches_api():
    expected = SPEC["definitions"]["TriageInput"]
    actual = app.openapi()["components"]["schemas"]["TriageInput"]
    assert set(expected["required"]) == set(actual["required"])
    assert expected["additionalProperties"] == actual["additionalProperties"]
    for field, schema in expected["properties"].items():
        for key, value in schema.items():
            assert actual["properties"][field][key] == value

def test_connector_response_requires_review(monkeypatch):
    key = "synthetic-contract-test-key-only-12345"
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    response = CLIENT.post(PATH, headers={"X-API-Key": key}, json={
        "setor": "Qualidade", "tipo_ocorrencia": "Registro",
        "descricao": "Material fora da especificacao"})
    assert response.status_code == 200
    result = response.json()
    schema = SPEC["definitions"]["TriageResult"]
    assert set(schema["required"]) <= set(result)
    assert result["prioridade"] in schema["properties"]["prioridade"]["enum"]
    assert result["aprovacao_humana"] is True
    assert result["metodo"] in schema["properties"]["metodo"]["enum"]

def test_connector_declares_failure_responses():
    responses = SPEC["paths"][PATH]["post"]["responses"]
    assert {"401", "422", "503"} <= set(responses)
