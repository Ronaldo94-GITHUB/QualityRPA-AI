from fastapi.testclient import TestClient
from app.main import app

def test_navigation():
    html = TestClient(app).get("/dashboard").text
    assert 'aria-label="Navegação industrial"' in html
    assert 'id="overview"' in html
    assert '@media(max-width:760px)' in html

def test_quality_summary():
    html = TestClient(app).get("/dashboard").text
    assert 'id="quality-summary"' in html
    assert 'Resultado técnico JSON' in html
    assert 'Interface específica pendente.' not in html
