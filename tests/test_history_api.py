import pytest
from fastapi.testclient import TestClient
from app.main import app

@pytest.fixture
def setup(monkeypatch, tmp_path):
    key = "x" * 40
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", key)
    monkeypatch.setenv("QUALITYRPA_HISTORY_PATH", str(tmp_path / "history.sqlite"))
    return TestClient(app), {"X-API-Key": key}

def test_history_auth(setup):
    client, headers = setup
    assert client.get("/api/v2/historico").status_code == 401
    assert client.post("/api/v2/historico", json={}).status_code == 401

def test_history_disabled(setup, monkeypatch):
    client, headers = setup
    monkeypatch.delenv("QUALITYRPA_HISTORY_PATH")
    assert client.get("/api/v2/historico", headers=headers).status_code == 503

def test_history_roundtrip(setup):
    client, headers = setup
    data = {"kind":"production","sector":"A","equipment":"M1","result":{"oee":79}}
    response = client.post("/api/v2/historico", headers=headers, json=data)
    assert response.status_code == 201
    assert response.json()["verified"] is False
    rows = client.get("/api/v2/historico?sector=A", headers=headers).json()["records"]
    assert rows[0]["id"] == response.json()["id"]
    assert rows[0]["result"] == data["result"]
    assert client.get("/api/v2/historico?sector=B", headers=headers).json()["records"] == []

def test_history_invalid_kind(setup):
    client, headers = setup
    assert client.post("/api/v2/historico", headers=headers, json={"kind":"bad","sector":"A","equipment":"M","result":{}}).status_code == 422

@pytest.mark.parametrize("query", ["limit=501","start=2026-01-01T00:00:00","start=2026-02-01T00:00:00Z&end=2026-01-01T00:00:00Z"])
def test_history_invalid_filters(setup, query):
    client, headers = setup
    assert client.get("/api/v2/historico?"+query, headers=headers).status_code == 422
