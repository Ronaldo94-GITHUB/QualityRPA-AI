from fastapi.testclient import TestClient
from app.main import app

def test_pareto_curve_contract():
    html = TestClient(app).get("/dashboard").text
    assert "renderParetoCurve(lastResult.categorias)" in html
    assert '"polyline"' in html
    assert "item.acumulado" in html

def test_flattened_export_contract():
    html = TestClient(app).get("/dashboard").text
    assert 'const metricKeys=[...Object.keys(labels),"npr","severidade"]' in html
    assert 'metricKeys.map' in html
    assert 'csvCell' in html
