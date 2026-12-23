from fastapi.testclient import TestClient
from app.main import app

def test_quality_dashboard_forms():
    html = TestClient(app).get("/dashboard").text
    assert 'id="quality-form"' in html
    assert 'id="method"' in html
    assert "/api/v2/qualidade/" in html
    for method in ("fmea","5w2h","pdca","8d","ishikawa","5porques","dmaic","pareto","estatistica"):
        assert method in html

def test_quality_dashboard_export():
    html = TestClient(app).get("/dashboard").text
    assert "quality-result.json" in html
    assert "URL.revokeObjectURL" in html
    assert "localStorage" not in html

def test_quality_dashboard_pareto():
    html = TestClient(app).get("/dashboard").text
    assert 'id="pareto-chart"' in html
    assert "item.acumulado" in html
