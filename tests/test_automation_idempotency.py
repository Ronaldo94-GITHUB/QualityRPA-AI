"""Regression for local, synthetic workflow replay and SQLite concurrency."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
from threading import Barrier, Event
import unittest
from unittest.mock import patch

from app.automation_workflow import WorkflowConflict, WorkflowStart, WorkflowStore


PAYLOAD = {
    "setor": "Producao",
    "tipo_ocorrencia": "Defeito",
    "descricao": "Defeito sintetico",
}


def request(request_id="idem-1", ttl=900, **changes):
    return WorkflowStart(
        request_id=request_id, ttl_seconds=ttl,
        ocorrencia={**PAYLOAD, **changes},
    )


def legacy_db(path):
    with closing(sqlite3.connect(path)) as db, db:
        db.execute("""CREATE TABLE workflows (
            id TEXT PRIMARY KEY, request_id TEXT UNIQUE NOT NULL,
            priority TEXT NOT NULL, ttl INTEGER NOT NULL,
            created REAL NOT NULL, expires REAL NOT NULL,
            status TEXT NOT NULL, decided REAL)""")
        db.execute("INSERT INTO workflows VALUES (?,?,?,?,?,?,?,?)",
                   ("a" * 32, "legacy", "alta", 900, 0, 900, "approved", 4))


class WorkflowIdempotencyTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = Path(self.tmp.name) / "workflows.sqlite"
        self.now = [100.0]
        self.clock = lambda: self.now[0]

    def store(self):
        return WorkflowStore(self.path, clock=self.clock)

    def test_exact_retry_after_reopen_and_decision(self):
        s = self.store()
        first = s.start(request())
        self.now[0] += 10
        self.assertEqual(self.store().start(request()), first)
        self.assertTrue(s.decide(first, "approved"))
        self.assertEqual(self.store().start(request()), first)
        row, = s.history()
        self.assertEqual(row["criado_em"], 100)
        self.assertEqual(row["expira_em"], 1000)
        self.assertEqual(row["decidido_em"], 110)
        self.assertEqual(row["status"], "approved")

    def test_retry_after_expiry_does_not_renew(self):
        s = self.store()
        first = s.start(request(ttl=5))
        self.now[0] += 5
        self.assertEqual(s.start(request(ttl=5)), first)
        self.assertEqual(s.read(first)["status"], "expired")
        self.assertEqual(len(s.history()), 1)
        self.assertFalse(s.decide(first, "approved"))

    def test_changed_fields_same_priority_and_ttl_conflict(self):
        s = self.store()
        first = s.start(request())
        for changes in (
            {"setor": "Manutencao"},
            {"tipo_ocorrencia": "Defeito diferente"},
            {"descricao": "Defeito em outro material"},
            {"ttl": 10},
        ):
            with self.subTest(changes=changes), self.assertRaises(WorkflowConflict):
                s.start(request(**changes))
        self.assertEqual(s.history()[0]["id"], first)
        self.assertEqual(len(s.history()), 1)

    def test_normalized_payload_retries_and_distinct_ids(self):
        s = self.store()
        first = s.start(request())
        self.assertEqual(s.start(request(setor="  Producao  ")), first)
        second = s.start(request(request_id="idem-2"))
        self.assertNotEqual(second, first)
        self.assertEqual(len(s.history()), 2)
        with closing(sqlite3.connect(self.path)) as db:
            digests = db.execute("SELECT request_fingerprint FROM workflows").fetchall()
        self.assertNotEqual(digests[0][0], digests[1][0])
        self.assertTrue(all(isinstance(d[0], bytes) and len(d[0]) == 49 for d in digests))
        self.assertNotIn(PAYLOAD["descricao"].encode(), self.path.read_bytes())

    def test_migration_preserves_history_and_rejects_unknown_legacy_replay(self):
        legacy_db(self.path)
        s = self.store()
        row, = s.history()
        self.assertEqual(row, {
            "id": "a" * 32, "prioridade": "alta", "criado_em": 0,
            "expira_em": 900, "decidido_em": 4, "status": "approved",
        })
        with self.assertRaises(WorkflowConflict):
            s.start(request(request_id="legacy"))
        self.assertFalse(s.decide(row["id"], "rejected"))
        identifier = s.start(request())
        self.assertEqual(self.store().start(request()), identifier)
        self.assertEqual(len(s.history()), 2)
        with closing(sqlite3.connect(self.path)) as db:
            self.assertEqual(db.execute(
                "SELECT request_fingerprint FROM workflows WHERE request_id='legacy'"
            ).fetchone(), (None,))

    def test_simultaneous_creation_on_new_database(self):
        gate = Barrier(8)
        def run(_):
            gate.wait(5)
            return self.store().start(request())
        with ThreadPoolExecutor(max_workers=8) as pool:
            ids = list(pool.map(run, range(8)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(len(self.store().history()), 1)

    def test_simultaneous_migration_on_legacy_database(self):
        legacy_db(self.path)
        gate = Barrier(6)
        def run(_):
            gate.wait(5)
            return self.store().start(request())
        with ThreadPoolExecutor(max_workers=6) as pool:
            ids = list(pool.map(run, range(6)))
        self.assertEqual(len(set(ids)), 1)
        self.assertEqual(len(self.store().history()), 2)
        self.assertEqual(self.store().read("a" * 32)["status"], "approved")

    def test_competing_payloads_same_request_id(self):
        s = self.store()
        gate = Barrier(2)
        def run(description):
            gate.wait(5)
            try:
                return s.start(request(descricao=description))
            except WorkflowConflict:
                return "conflict"
        with ThreadPoolExecutor(max_workers=2) as pool:
            results = list(pool.map(run, ["Defeito tipo A", "Defeito tipo B"]))
        self.assertEqual(results.count("conflict"), 1)
        self.assertEqual(len(s.history()), 1)
        self.assertIn(s.history()[0]["id"], results)

    def test_only_one_concurrent_decision(self):
        s = self.store()
        identifier = s.start(request())
        self.now[0] += 4
        gate = Barrier(3)
        def run(decision):
            gate.wait(5)
            return decision, s.decide(identifier, decision)
        with ThreadPoolExecutor(max_workers=3) as pool:
            results = dict(pool.map(run, ["approved", "rejected", "cancelled"]))
        self.assertEqual(sum(results.values()), 1)
        winner = next(key for key, result in results.items() if result)
        self.assertEqual(s.read(identifier)["status"], winner)
        self.assertEqual(s.history()[0]["decidido_em"], 104)
        self.assertEqual(s.metrics()["estados"], {winner: 1})
        self.assertEqual(s.metrics()["tempo_medio_decisao_segundos"], 4)

    def test_expiry_while_waiting_for_write_lock(self):
        s = self.store()
        identifier = s.start(request(ttl=5))
        original_connect = sqlite3.connect
        entered = Event()
        def traced_connect(*args, **kwargs):
            connection = original_connect(*args, **kwargs)
            connection.set_trace_callback(
                lambda sql: entered.set() if sql == "BEGIN IMMEDIATE" else None
            )
            return connection
        with closing(original_connect(self.path)) as writer:
            writer.execute("BEGIN IMMEDIATE")
            with ThreadPoolExecutor(max_workers=1) as pool, patch(
                "app.automation_workflow.sqlite3.connect", side_effect=traced_connect
            ):
                future = pool.submit(s.decide, identifier, "approved")
                try:
                    self.assertTrue(entered.wait(3))
                    self.now[0] = 105
                finally:
                    writer.rollback()
                self.assertFalse(future.result(timeout=5))
        self.assertEqual(s.read(identifier)["status"], "expired")
        self.assertIsNone(s.history()[0]["decidido_em"])

    def test_corrupt_or_unknown_fingerprint_fails_closed(self):
        s = self.store()
        identifier = s.start(request())
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("UPDATE workflows SET request_fingerprint=? WHERE id=?", (b"unknown", identifier))
        with self.assertRaises(WorkflowConflict):
            s.start(request())
        self.assertEqual(len(s.history()), 1)


class WorkflowIdempotencyHTTPTests(unittest.TestCase):
    def test_http_contract(self):
        import os
        from fastapi.testclient import TestClient
        from app.main import app
        with TemporaryDirectory() as tmp, patch.dict(os.environ, {
            "QUALITYRPA_INTEGRATION_KEY": "x" * 48,
            "QUALITYRPA_AUTOMATION_PATH": str(Path(tmp) / "http.sqlite"),
        }):
            client = TestClient(app)
            url = "/api/v2/automacao/processos"
            headers = {"X-API-Key": "x" * 48}
            original = request().model_dump(mode="json")
            first = client.post(url, headers=headers, json=original)
            self.assertEqual(first.status_code, 201)
            self.assertEqual(client.post(url, headers=headers, json=original).json()["id"], first.json()["id"])
            changed = request(descricao="Defeito distinto").model_dump(mode="json")
            conflict = client.post(url, headers=headers, json=changed)
            self.assertEqual(conflict.status_code, 409)
            self.assertEqual(conflict.json(), {"detail": "Request conflict"})
            self.assertEqual(client.post(url, json=original).status_code, 401)
            history = client.get("/api/v2/automacao/historico", headers=headers)
            self.assertEqual(len(history.json()["processos"]), 1)
            self.assertNotIn("request_fingerprint", history.text)
            self.assertNotIn(PAYLOAD["descricao"], history.text)
