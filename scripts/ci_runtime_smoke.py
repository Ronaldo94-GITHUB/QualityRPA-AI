"""Exercise actual Uvicorn startup on loopback, with disposable synthetic data."""
import json
from io import BytesIO
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

from openpyxl import load_workbook


def request(base, path, *, key=None, payload=None):
    headers = {"Accept": "*/*"}
    if key is not None:
        headers["X-API-Key"] = key
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = Request(base + path, data=data, headers=headers)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, dict(response.headers.items()), response.read()
    except HTTPError as exc:
        with exc:
            return exc.code, dict(exc.headers.items()), exc.read()


def verify(base, key):
    status, _, data = request(base, "/health")
    assert status == 200 and json.loads(data)["status"] == "online"
    for path in ("/dashboard", "/automacao", "/inteligencia", "/conhecimento"):
        status, headers, _ = request(base, path)
        headers = {k.lower(): v for k, v in headers.items()}
        assert status == 200 and headers.get("cache-control") == "no-store"
        assert "frame-ancestors 'none'" in headers.get("content-security-policy", "")
    payload = {
        "request_id": "ci-synthetic-1",
        "ttl_seconds": 60,
        "ocorrencia": {"setor": "Producao", "tipo_ocorrencia": "Defeito",
                       "descricao": "Defeito sintetico de teste"},
    }
    url = "/api/v2/automacao/processos"
    assert request(base, url, payload=payload)[0] == 401
    status, _, data = request(base, url, key=key, payload=payload)
    process = json.loads(data)
    assert status == 201 and process["status"] == "pending"
    assert not process["acao_autorizada"] and not process["execucao_autonoma"]
    status, _, data = request(base, url, key=key, payload=payload)
    assert status == 201 and json.loads(data)["id"] == process["id"]
    decision_url = url + "/" + process["id"] + "/decisao"
    status, _, data = request(base, decision_url, key=key, payload={"decisao": "approved"})
    assert status == 200 and json.loads(data)["status"] == "approved"
    status, headers, data = request(base, "/api/v2/automacao/historico/xlsx", key=key)
    assert status == 200
    assert {k.lower(): v for k, v in headers.items()}["content-type"] == (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    with BytesIO(data) as stream:
        book = load_workbook(stream)
        assert book.sheetnames == ["Histórico", "Indicadores", "Resumo gerencial"]
        assert book["Histórico"].max_row == 2
        assert book["Histórico"]["C2"].value == "Aprovado"
        book.close()


def main():
    root = Path(__file__).resolve().parents[1]
    key = secrets.token_urlsafe(48)
    with TemporaryDirectory(prefix="qualityrpa-smoke-") as tmp:
        data = Path(tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith("QUALITYRPA_")}
        env.update({
            "QUALITYRPA_INTEGRATION_KEY": key,
            "QUALITYRPA_ALLOWED_HOSTS": "127.0.0.1,localhost",
            "QUALITYRPA_ALLOWED_WORKFLOWS": "industrial,documental,automacao",
            "QUALITYRPA_OCR_ENABLED": "false",
            "QUALITYRPA_AUTOMATION_PATH": str(data / "automation.sqlite"),
            "QUALITYRPA_HISTORY_PATH": str(data / "history.sqlite"),
            "QUALITYRPA_AI_AUDIT_PATH": str(data / "audit.sqlite"),
        })
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(port), "--no-access-log"],
            cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Runtime exited before startup")
                try:
                    if request(base, "/health")[0] == 200:
                        break
                except (URLError, OSError):
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError("Runtime startup timed out")
            verify(base, key)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print("LOOPBACK_RUNTIME_SMOKE=PASS")
    print("DATABASE_SCOPE=DISPOSABLE_SYNTHETIC")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
