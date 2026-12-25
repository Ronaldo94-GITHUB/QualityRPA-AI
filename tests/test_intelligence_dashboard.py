from fastapi.testclient import TestClient
from app.main import app

def test_intelligence_dashboard():
    r = TestClient(app).get("/inteligencia")
    assert r.status_code == 200
    assert "Intelligence Center" in r.text
    assert "/api/v2/ia/consultar" in r.text
    assert "/api/v2/ia/auditoria" in r.text
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-frame-options"] == "DENY"
    assert "connect-src 'self'" in r.headers["content-security-policy"]
