from fastapi.testclient import TestClient
from app.main import app

def test_pareto_axes():
    html = TestClient(app).get("/dashboard").text
    assert 'p<=100;p+=20' in html
    assert 'axisNode("text"' in html
    assert 'rect.append(tip)' in html

def test_collapsible_history():
    html = TestClient(app).get("/dashboard").text
    assert 'details.append(line)' in html
    assert 'Detalhes dos ' in html
    assert 'svg.style.maxHeight="420px"' in html
