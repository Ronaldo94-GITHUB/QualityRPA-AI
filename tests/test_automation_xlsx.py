from datetime import datetime, timezone
from io import BytesIO

import pytest
from fastapi.testclient import TestClient
from openpyxl import load_workbook

from app.automation_export import XLSX_MIME, history_xlsx
from app.automation_workflow import WorkflowStart, WorkflowStore
from app.main import app

URL = "/api/v2/automacao/historico/xlsx"
KEY = {"X-API-Key": "x" * 48}
PAYLOAD = {"setor": "Producao", "tipo_ocorrencia": "Defeito", "descricao": "Defeito sintetico"}


@pytest.fixture
def export_client(monkeypatch, tmp_path):
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", "x" * 48)
    path = tmp_path / "automation.sqlite"
    monkeypatch.setenv("QUALITYRPA_AUTOMATION_PATH", str(path))
    now = [datetime(2025, 1, 1, 12, tzinfo=timezone.utc).timestamp()]
    store = WorkflowStore(path, clock=lambda: now[0])
    for i, state in enumerate(("approved", "rejected", "cancelled", "expired")):
        identifier = store.start(WorkflowStart(ocorrencia=PAYLOAD, request_id=str(i), ttl_seconds=60))
        if state != "expired":
            now[0] += 5
            assert store.decide(identifier, state)
    now[0] += 61
    store.start(WorkflowStart(ocorrencia=PAYLOAD, request_id="pending", ttl_seconds=3600))
    # Keep the pending record pending relative to the application's real clock.
    # A fixed historical timestamp is useful for the three decided records only.
    import sqlite3
    import time
    from contextlib import closing
    with closing(sqlite3.connect(path)) as db, db:
        current = time.time()
        db.execute("UPDATE workflows SET created=?, expires=? WHERE request_id='pending'",
                   (current, current + 3600))
    return TestClient(app), path


def open_response(response):
    assert response.status_code == 200
    assert response.headers["content-type"] == XLSX_MIME
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert 'attachment; filename="qualityrpa-automation.xlsx"' == response.headers["content-disposition"]
    return load_workbook(BytesIO(response.content))


def test_format_and_metrics(export_client):
    client, path = export_client
    previous = path.read_bytes()
    w = open_response(client.get(URL, headers=KEY))
    assert w.sheetnames == ["Histórico", "Indicadores", "Resumo gerencial"]
    assert w.active.title == "Resumo gerencial"
    history = w["Histórico"]
    assert history.max_row == 6
    assert history.freeze_panes == "A2"
    assert history.auto_filter.ref == "A1:F6"
    assert history["D2"].is_date
    assert len(w["Indicadores"]._charts) == 1
    assert [w["Indicadores"].cell(r, 2).value for r in range(2, 8)] == [1, 1, 1, 1, 1, 5]
    summary = w["Resumo gerencial"]
    assert summary["B2"].value == 5
    assert summary["B3"].value == pytest.approx(.8)
    assert summary["B4"].value == pytest.approx(.2)
    assert summary["B5"].value == pytest.approx(.2)
    assert summary["B6"].value == pytest.approx(2/3)
    assert summary["B7"].value == pytest.approx(5)
    assert path.read_bytes() == previous


@pytest.mark.parametrize("query,expected", [
    ({"status": "approved", "prioridade": "alta"}, 1),
    ({"status": "expired"}, 1),
    ({"prioridade": "critica"}, 0),
    ({"limite": 1}, 1),
])
def test_filters(export_client, query, expected):
    client, _ = export_client
    w = open_response(client.get(URL, params=query, headers=KEY))
    assert w["Histórico"].max_row == expected + 1
    assert w["Resumo gerencial"]["B2"].value == expected
    if query.get("status") == "approved":
        assert w["Histórico"]["C2"].value == "Aprovado"
        assert w["Histórico"]["D2"].value == datetime(2025, 1, 1, 9)
    if not expected:
        assert w["Resumo gerencial"]["B3"].value is None
        assert w["Resumo gerencial"]["B6"].value is None


@pytest.mark.parametrize("query", [{"status": "bad"}, {"prioridade": "bad"}, {"limite": 0}, {"limite": 501}])
def test_validation(export_client, query):
    client, _ = export_client
    assert client.get(URL, params=query, headers=KEY).status_code == 422


def test_authentication(export_client, monkeypatch):
    client, _ = export_client
    assert client.get(URL).status_code == 401
    assert client.get(URL, headers={"X-API-Key": "wrong"}).status_code == 401
    monkeypatch.delenv("QUALITYRPA_INTEGRATION_KEY")
    assert client.get(URL, headers=KEY).status_code == 503
    monkeypatch.setenv("QUALITYRPA_INTEGRATION_KEY", "x" * 48)
    monkeypatch.delenv("QUALITYRPA_AUTOMATION_PATH")
    assert client.get(URL, headers=KEY).status_code == 503


@pytest.mark.parametrize("value", ["=1+1", "+1", "-1", "@SUM(A1)", "\t=1+1", "=HYPERLINK(\"https://example.com\",\"x\")"])
def test_literal_safe_cells(value):
    row = {"id": value, "prioridade": "alta", "status": "pending",
           "criado_em": 1735732800, "expira_em": 1735732860, "decidido_em": None}
    w = load_workbook(BytesIO(history_xlsx([row])))
    assert w["Histórico"]["A2"].value == value
    assert w["Histórico"]["A2"].data_type == "s"
    assert w["Histórico"]["A2"].hyperlink is None
    assert w["Histórico"]["F2"].value is None
    assert not w._external_links
    assert not any(cell.data_type == "f" for sheet in w for cells in sheet for cell in cells)


def test_ui_and_contract():
    client = TestClient(app)
    page = client.get("/automacao").text
    for marker in ("exportXlsx", "Exportar Excel (.xlsx)", "/historico/xlsx?",
                   "qualityrpa-automation.xlsx", "historyQuery()", "CSV para Excel"):
        assert marker in page
    schema = client.get("/openapi.json").json()
    assert XLSX_MIME in schema["paths"][URL]["get"]["responses"]["200"]["content"]
