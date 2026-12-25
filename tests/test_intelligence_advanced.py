from fastapi.testclient import TestClient
import app.main as main
from app.ai_limits import RequestLimiter

def test_dashboard_navigation():
    c=TestClient(main.app)
    assert 'href="/inteligencia"' in c.get("/dashboard").text
    page=c.get("/inteligencia").text
    for marker in ("Nova sessão","Ver memória","Excluir sessão","/api/v2/ia/sessoes","Entrada mascarada","progress"):
        assert marker in page

def test_natural_query(monkeypatch):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY","x"*48)
    monkeypatch.delenv("QUALITYRPA_AI_AUDIT_PATH",raising=False)
    monkeypatch.setattr(main,"ai_limiter",RequestLimiter())
    r=TestClient(main.app).post("/api/v2/ia/consultar",headers={"X-API-Key":"x"*48},json={"consulta":"Como calcular OEE?"})
    assert r.status_code==200
    assert "KB-002" in [f["fonte"] for f in r.json()["fontes"]]
