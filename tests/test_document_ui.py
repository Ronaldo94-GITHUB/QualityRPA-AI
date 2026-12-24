from fastapi.testclient import TestClient
from app.main import app

client = TestClient(app)

def test_document_navigation():
    assert 'href="/documentos"' in client.get("/dashboard").text

def test_document_cards_export():
    html = client.get("/documentos").text
    assert 'id="cards"' in html
    assert 'id="export"' in html
    assert "document-analysis.json" in html
    assert "URL.revokeObjectURL" in html
    assert "localStorage" not in html
