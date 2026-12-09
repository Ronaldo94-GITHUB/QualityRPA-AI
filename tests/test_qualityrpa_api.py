from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)


def payload():
    return {
        "nome": "Operador Teste",
        "email": "teste@example.com",
        "setor": "Qualidade",
        "tipo_ocorrencia": "Nao conformidade",
        "descricao": "Material fora da especificacao."
    }


def test_health():
    response = client.get("/health")
    assert response.status_code == 200
    assert response.json()["status"] == "online"


def test_processamento():
    response = client.post("/processar", json=payload())
    assert response.status_code == 200
    assert response.json()["status"] == "processado"


def test_protocolo():
    response = client.post("/processar", json=payload())
    assert response.json()["protocolo"]


def test_email_content():
    data = payload()
    response = client.post("/processar", json=data)
    result = response.json()

    assert result["destinatario"] == data["email"]
    assert result["assunto"]
    assert data["descricao"] in result["mensagem"]


def test_invalid_email():
    data = payload()
    data["email"] = "email-invalido"

    response = client.post("/processar", json=data)
    assert response.status_code == 422


def test_missing_fields():
    response = client.post("/processar", json={})
    assert response.status_code == 422


def test_empty_description():
    data = payload()
    data["descricao"] = " "

    response = client.post("/processar", json=data)
    assert response.status_code == 422


def test_unique_protocol():
    first = client.post("/processar", json=payload()).json()
    second = client.post("/processar", json=payload()).json()

    assert first["protocolo"] != second["protocolo"]
