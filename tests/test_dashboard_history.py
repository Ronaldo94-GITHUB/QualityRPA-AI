from fastapi.testclient import TestClient
from app.main import app

def test_history_interface():
    html = TestClient(app).get("/dashboard").text
    assert 'id="history-filter"' in html
    assert 'id="history-save"' in html
    assert "/api/v2/historico" in html

def test_history_export():
    html = TestClient(app).get("/dashboard").text
    assert "industrial-history.csv" in html
    assert "csvCell" in html
    assert "não verificados" in html

def test_history_explicit_capture():
    html = TestClient(app).get("/dashboard").text
    assert 'historyRequest("POST"' in html
    assert "lastIndustrial" in html
    assert 'name="equipment"' in html
