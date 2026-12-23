from fastapi.testclient import TestClient
from app.main import app

def test_executive_charts():
    html = TestClient(app).get("/dashboard").text
    assert 'id="history-kpis"' in html
    assert 'id="history-trends"' in html
    assert "renderHistoryCharts(historyRows)" in html

def test_single_save_guard():
    html = TestClient(app).get("/dashboard").text
    assert "savedCalculations.has(capture)" in html
    assert "savedCalculations.add(capture)" in html

def test_quality_capture():
    html = TestClient(app).get("/dashboard").text
    assert 'kind:"quality",result:{method:selected' in html
