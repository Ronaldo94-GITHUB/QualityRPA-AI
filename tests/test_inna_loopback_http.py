"""Integration tests across actual local HTTP sockets, with synthetic data only."""
from contextlib import closing, contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
from pathlib import Path
import secrets
import socket
import sqlite3
from tempfile import TemporaryDirectory
from threading import Thread
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from app.inna_loss_contract import decode_request, estimate_loss
from app.inna_loopback_http import (HOST, AUTH_HEADERS, CLOSE_DRAIN_LIMIT,
                                  CLOSE_DRAIN_TIMEOUT, SyntheticHTTPServer,
                                  TransportError, receiver, send_estimate)
from app.inna_service_auth import MAX_BODY, METHOD, PATH, SCOPE, SyntheticCredential, sign_fixture
from app.inna_synthetic_ledger import SyntheticLedger, SyntheticLossConnector

BODY = (Path(__file__).resolve().parents[1] / "integrations/inna/example.synthetic.json").read_bytes()
NOW = 1_800_000_000
TENANT = "synthetic-tenant-a"


class LoopbackTests(unittest.TestCase):
    def setUp(self):
        self.tmp = TemporaryDirectory(prefix="qualityrpa-http-test-")
        self.addCleanup(self.tmp.cleanup)
        self.db = Path(self.tmp.name) / "pilot.sqlite"
        self.ledger = SyntheticLedger.create(self.db)
        self.key = SyntheticCredential("synthetic-test-http-a", secrets.token_bytes(32),
                                       TENANT, SCOPE, NOW-300, NOW+300)
        self.other = SyntheticCredential("synthetic-test-http-b", secrets.token_bytes(32),
                                         "synthetic-tenant-b", SCOPE, NOW-300, NOW+300)
        self.connector = self.make(self.ledger)

    def make(self, ledger):
        return SyntheticLossConnector([self.key, self.other], ledger, clock=lambda: NOW)

    def signed(self, body=BODY, key=None, stamp=NOW):
        env = sign_fixture(body, key or self.key, stamp, str(uuid4()))
        return {"Content-Type": "application/json",
                **{name: str(env[k]) for k, name in AUTH_HEADERS.items()}}

    def request(self, port, body=BODY, headers=None, path=PATH, method=METHOD):
        with closing(http.client.HTTPConnection(HOST, port, timeout=5)) as conn:
            conn.request(method, path, body=body,
                         headers=self.signed(body) if headers is None else headers)
            response = conn.getresponse()
            payload = json.loads(response.read())
            self.assertEqual(response.getheader("Cache-Control"), "no-store")
            return response.status, payload

    def counts(self):
        with closing(sqlite3.connect(self.db)) as conn:
            return tuple(conn.execute("SELECT count(*) FROM "+t).fetchone()[0]
                         for t in ("nonce_claims", "loss_events"))

    def assert_status(self, expected, **kwargs):
        with receiver(self.connector, TENANT) as port:
            status, response = self.request(port, **kwargs)
        self.assertEqual(status, expected)
        if expected != 200:
            self.assertEqual(set(response), {"error"})

    def test_exact_receipt_and_no_action(self):
        with receiver(self.connector, TENANT) as port:
            result = send_estimate(port, BODY, self.key, NOW)
        self.assertEqual(result["result"], estimate_loss(decode_request(BODY)))
        self.assertEqual(result["result"]["estimated_total_cost_cents"], 27000)
        self.assertIs(result["result"]["action_authorized"], False)
        self.assertIs(result["result"]["review_required"], True)
        self.assertIs(result["idempotent_replay"], False)
        self.assertEqual(self.counts(), (1, 1))

    def test_persistent_replay_and_retry_after_restart(self):
        nonce = str(uuid4())
        with receiver(self.connector, TENANT) as port:
            first = send_estimate(port, BODY, self.key, NOW, nonce=nonce)
        with receiver(self.make(SyntheticLedger(self.db)), TENANT) as port:
            with self.assertRaises(TransportError) as rejected:
                send_estimate(port, BODY, self.key, NOW, nonce=nonce)
            self.assertEqual(rejected.exception.status, 401)
            replay = send_estimate(port, BODY, self.key, NOW)
        self.assertIs(replay["idempotent_replay"], True)
        self.assertEqual(first["result"], replay["result"])
        self.assertEqual(self.counts(), (2, 1))

    def test_unsigned(self):
        self.assert_status(401, headers={"Content-Type": "application/json"})
        self.assertEqual(self.counts(), (0, 0))

    def test_body_tamper(self):
        self.assert_status(401, body=BODY+b" ", headers=self.signed())
        self.assertEqual(self.counts(), (0, 0))

    def test_wrong_tenant(self):
        self.assert_status(401, headers=self.signed(key=self.other))
        self.assertEqual(self.counts(), (0, 0))

    def test_expired_timestamp(self):
        self.assert_status(401, headers=self.signed(stamp=NOW-61))
        self.assertEqual(self.counts(), (0, 0))

    def test_noncanonical_timestamp(self):
        headers = self.signed()
        headers[AUTH_HEADERS["timestamp"]] = "0"+str(NOW)
        self.assert_status(401, headers=headers)
        self.assertEqual(self.counts(), (0, 0))

    def test_tenant_header_rejected(self):
        self.assert_status(400, headers={**self.signed(), "X-Tenant": TENANT})
        self.assertEqual(self.counts(), (0, 0))

    def test_invalid_contract(self):
        self.assert_status(422, body=b'{"mode":"production"}')
        self.assertEqual(self.counts(), (1, 0))

    def test_event_conflict(self):
        self.assert_status(200)
        self.assert_status(409, body=json.dumps({**json.loads(BODY), "scrap_units": 9}).encode())
        self.assertEqual(self.counts(), (2, 1))

    def test_media_type(self):
        self.assert_status(415, headers={**self.signed(), "Content-Type": "text/plain"})

    def test_oversize(self):
        self.assert_status(413, body=b" "* (MAX_BODY+1), headers=self.signed())

    def test_wrong_host(self):
        self.assert_status(400, headers={**self.signed(), "Host":"localhost"})

    def test_wrong_path(self):
        self.assert_status(404, path=PATH+"?x=1")
        self.assertEqual(self.counts(), (0, 0))

    def test_wrong_path_repeated(self):
        # Exercise repeated early rejection with a body, without retrying
        # a failed assertion or accepting a connection reset as success.
        with receiver(self.connector, TENANT) as port:
            for _ in range(25):
                status, result = self.request(port, path=PATH+"?x=1")
                self.assertEqual(status, 404)
                self.assertEqual(set(result), {"error"})
        self.assertEqual(self.counts(), (0, 0))

    def test_wrong_path_body_sent_after_error_response(self):
        # Force the race: send headers first, read the rejection, and only
        # then send the body originally declared by Content-Length.
        with receiver(self.connector, TENANT) as port:
            with closing(socket.create_connection((HOST, port), timeout=5)) as sock:
                headers = (
                    f"POST {PATH}?x=1 HTTP/1.1\r\n"
                    f"Host: {HOST}:{port}\r\n"
                    f"Content-Length: {len(BODY)}\r\n"
                    "Content-Type: application/json\r\n\r\n"
                ).encode("ascii")
                sock.sendall(headers)
                with closing(http.client.HTTPResponse(sock)) as response:
                    response.begin()
                    self.assertEqual(response.status, 404)
                    self.assertEqual(set(json.loads(response.read())), {"error"})
                    sock.sendall(BODY)
                    sock.shutdown(socket.SHUT_WR)
        self.assertEqual(self.counts(), (0, 0))

    def test_close_drain_bounded_by_bytes(self):
        peer = Mock()
        peer.recv.side_effect = lambda n: b"x" * n
        with SyntheticHTTPServer(self.connector, TENANT) as server:
            server.shutdown_request(peer)
        peer.shutdown.assert_called_once_with(socket.SHUT_WR)
        peer.close.assert_called_once()
        self.assertEqual(sum(c.args[0] for c in peer.recv.call_args_list),
                         CLOSE_DRAIN_LIMIT)
        self.assertTrue(all(0 < c.args[0] <= CLOSE_DRAIN_TIMEOUT
                            for c in peer.settimeout.call_args_list))

    def test_close_drain_absolute_deadline(self):
        peer = Mock()
        peer.recv.return_value = b"x"
        with SyntheticHTTPServer(self.connector, TENANT) as server:
            with patch("app.inna_loopback_http.monotonic",
                       side_effect=[10.0, 10.5, 11.1]):
                server.shutdown_request(peer)
        peer.recv.assert_called_once()
        peer.settimeout.assert_called_once_with(0.5)
        peer.close.assert_called_once()

    def test_close_drain_timeout_still_closes(self):
        peer = Mock()
        peer.recv.side_effect = TimeoutError()
        with SyntheticHTTPServer(self.connector, TENANT) as server:
            server.shutdown_request(peer)
        peer.shutdown.assert_called_once_with(socket.SHUT_WR)
        peer.recv.assert_called_once()
        peer.close.assert_called_once()

    def test_method_denial(self):
        self.assert_status(405, method="GET")

    def test_transfer_encoding_rejected(self):
        self.assert_status(400, headers={**self.signed(), "Transfer-Encoding":"chunked",
                                         "Content-Length": str(len(BODY))})

    def test_duplicate_auth_header(self):
        with receiver(self.connector, TENANT) as port:
            with closing(http.client.HTTPConnection(HOST, port, timeout=5)) as conn:
                conn.putrequest(METHOD, PATH)
                for name, value in self.signed().items():
                    conn.putheader(name, value)
                conn.putheader(AUTH_HEADERS["key_id"], self.key.key_id)
                conn.putheader("Content-Length", str(len(BODY)))
                conn.endheaders(BODY)
                response = conn.getresponse()
                self.assertEqual(response.status, 400)
                self.assertEqual(set(json.loads(response.read())), {"error"})
        self.assertEqual(self.counts(), (0, 0))

    def test_database_unavailable(self):
        with closing(sqlite3.connect(self.db)) as lock:
            lock.execute("BEGIN IMMEDIATE")
            try:
                self.assert_status(503)
            finally:
                lock.rollback()
        self.assertEqual(self.counts(), (0, 0))

    def test_client_rejects_non_port(self):
        for port in (None, "127.0.0.1", 0, True, 65536):
            with self.subTest(port=port), self.assertRaises(TransportError):
                send_estimate(port, BODY, self.key, NOW)

    @contextmanager
    def fake_peer(self, status, raw):
        class FakeHandler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.send_header("Location", "http://127.0.0.1:1/")
                self.end_headers()
                self.wfile.write(raw)
        srv = HTTPServer((HOST, 0), FakeHandler)
        worker = Thread(target=srv.serve_forever, kwargs={"poll_interval": .05}, daemon=True)
        worker.start()
        try:
            yield srv.server_port
        finally:
            srv.shutdown()
            worker.join(4)
            srv.server_close()

    def test_client_rejects_redirect(self):
        with self.fake_peer(302, b'{}') as port:
            with self.assertRaises(TransportError) as error:
                send_estimate(port, BODY, self.key, NOW)
        self.assertEqual(error.exception.status, 302)

    def test_client_rejects_bad_receipt(self):
        wrong = estimate_loss(decode_request(BODY))
        wrong["action_authorized"] = True
        for raw in (b'{"result":{},"result":{},"idempotent_replay":false}',
                    b'not json',
                    json.dumps({"result":wrong, "idempotent_replay":False}).encode()):
            with self.subTest(raw=raw[:20]), self.fake_peer(200, raw) as port:
                with self.assertRaises(TransportError):
                    send_estimate(port, BODY, self.key, NOW)


if __name__ == "__main__":
    unittest.main()
