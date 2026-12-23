from fastapi.testclient import TestClient
from app.main import app

def test_dashboard():
    response = TestClient(app).get("/dashboard")
    assert response.status_code == 200
    assert "text/html" in response.headers["content-type"]
    assert "QualityRPA AI" in response.text

def test_dashboard_headers():
    response = TestClient(app).get("/dashboard")
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-frame-options"] == "DENY"

def test_dashboard_contract():
    html = TestClient(app).get("/dashboard").text
    assert "X-API-Key" in html
    assert "/api/v2/industrial/" in html
    assert 'bind("production","producao")' in html
    assert 'bind("maintenance","manutencao")' in html
    assert "localStorage" not in html
