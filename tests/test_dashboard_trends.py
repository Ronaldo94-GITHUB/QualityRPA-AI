from fastapi.testclient import TestClient
from app.main import app

def test_time_scaled_trends():
    html = TestClient(app).get("/dashboard").text
    assert "renderTrendLine(series,key,label)" in html
    assert "Date.parse(r.created)" in html
    assert "(times[i]-start)/(end-start)" in html

def test_quality_history_indicators():
    html = TestClient(app).get("/dashboard").text
    assert 'npr:"NPR (FMEA)"' in html
    assert 'severidade:"Severidade (FMEA)"' in html
