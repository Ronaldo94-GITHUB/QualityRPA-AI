import pytest
from fastapi.testclient import TestClient
from app.main import app
from app.ai_memory import SessionMemory
import app.main as main

@pytest.fixture
def setup(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", "x"*48)
    monkeypatch.setattr(main, "ai_sessions", SessionMemory())
    return TestClient(app), {"X-API-Key": "x"*48}

URL = "/api/v2/ia/sessoes"
QUERY = "/api/v2/ia/consultar"

def create(client, headers):
    r = client.post(URL, headers=headers)
    assert r.status_code == 201
    assert r.headers["cache-control"] == "no-store"
    return {**headers, "X-AI-Session": r.json()["sessao"]}

def test_lifecycle(setup):
    c,h = setup
    a,b = create(c,h),create(c,h)
    assert c.post(QUERY,headers=a,json={"consulta":"OEE"}).status_code == 200
    assert c.get(URL,headers=a).json()["referencias"] == [["KB-002"]]
    assert c.get(URL,headers=b).json()["referencias"] == []
    assert c.delete(URL,headers=a).status_code == 200
    assert c.get(URL,headers=a).status_code == 404
    assert c.post(QUERY,headers=a,json={"consulta":"OEE"}).status_code == 404

def test_authentication(setup):
    c,h = setup
    a = create(c,h)
    assert c.post(URL).status_code == 401
    assert c.get(URL,headers={"X-AI-Session":a["X-AI-Session"]}).status_code == 401
    assert c.delete(URL,headers={"X-AI-Session":a["X-AI-Session"]}).status_code == 401

def test_invalid_session(setup):
    c,h = setup
    a = {**h,"X-AI-Session":"invalid"}
    assert c.get(URL,headers=a).status_code == 404
    assert c.delete(URL,headers=a).status_code == 404
    assert c.post(QUERY,headers=a,json={"consulta":"OEE"}).status_code == 404

def test_capacity(setup,monkeypatch):
    c,h = setup
    monkeypatch.setattr(main,"ai_sessions",SessionMemory(capacity=1))
    create(c,h)
    assert c.post(URL,headers=h).status_code == 429
