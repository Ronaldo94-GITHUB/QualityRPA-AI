"""Real loopback HTTP transport to a synthetic receiver, never an INNA deployment."""
from contextlib import contextmanager
import http.client
from http.server import BaseHTTPRequestHandler, HTTPServer
import json
import re
import socket
from time import monotonic
from threading import Thread
from uuid import uuid4

from app.inna_loss_contract import ContractError, decode_request, estimate_loss
from app.inna_service_auth import AuthRejected, METHOD, PATH, MAX_BODY, sign_fixture
from app.inna_synthetic_ledger import EventConflict, LedgerUnavailable, SyntheticLossConnector

HOST = "127.0.0.1"
TIMEOUT = 3
MAX_RESPONSE = 8192
CLOSE_DRAIN_TIMEOUT = 1.0
CLOSE_DRAIN_LIMIT = 2 * MAX_BODY
AUTH_HEADERS = {
    "key_id": "X-QualityRPA-Key-Id",
    "timestamp": "X-QualityRPA-Timestamp",
    "nonce": "X-QualityRPA-Nonce",
    "signature": "X-QualityRPA-Signature",
}
ALLOWED_HEADERS = {x.lower() for x in AUTH_HEADERS.values()} | {
    "host", "content-length", "content-type", "connection", "accept-encoding",
}
ERRORS = {400: "Invalid request", 401: "Service authentication rejected",
          404: "Not found", 405: "Method not allowed", 409: "Event conflict",
          413: "Payload too large", 415: "Unsupported media type",
          422: "Invalid contract", 431: "Invalid headers", 503: "Receiver unavailable"}


class TransportError(RuntimeError):
    def __init__(self, status=None):
        self.status = status
        super().__init__("Synthetic HTTP request rejected" if status is not None
                         else "Synthetic HTTP transport unavailable")


class SyntheticHTTPServer(HTTPServer):
    """Single-threaded disposable server, strictly loopback and ephemeral port."""
    allow_reuse_address = False

    def __init__(self, connector, expected_tenant):
        if type(connector) is not SyntheticLossConnector:
            raise TransportError()
        self.connector = connector
        self.expected_tenant = expected_tenant
        super().__init__((HOST, 0), Receiver)

    def get_request(self):
        sock, peer = super().get_request()
        sock.settimeout(TIMEOUT)
        return sock, peer

    def shutdown_request(self, request):
        # An early rejection can leave request bytes unread. Closing a TCP
        # socket with pending input may reset the connection and discard the
        # HTTP error response (notably on Windows). Half-close the write side
        # first, then discard pending input within a strict time/byte budget.
        # These bytes are never parsed, authenticated, stored or logged.
        try:
            request.shutdown(socket.SHUT_WR)
            deadline = monotonic() + CLOSE_DRAIN_TIMEOUT
            budget = CLOSE_DRAIN_LIMIT
            while budget:
                remaining = deadline - monotonic()
                if remaining <= 0:
                    break
                request.settimeout(remaining)
                chunk = request.recv(min(4096, budget))
                if not chunk:
                    break
                budget -= len(chunk)
        except OSError:
            # Peer closed/reset, or the bounded drain timed out. The
            # rejection remains final; there is no retry or admission.
            pass
        finally:
            self.close_request(request)

    def handle_error(self, request, client_address):
        # Do not log request/exception details; no raw credentials or bodies.
        pass


class Receiver(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.0"
    server_version = "QualityRPA-Synthetic"
    sys_version = ""

    def log_message(self, *args):
        pass

    def version_string(self):
        return self.server_version

    def _reply(self, status, value):
        self.close_connection = True
        payload = json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        if getattr(self, "command", "") != "HEAD":
            self.wfile.write(payload)

    def send_error(self, code, message=None, explain=None):
        self._reply(code, {"error": ERRORS.get(code, "Request rejected")})

    def _one(self, name):
        values = self.headers.get_all(name, [])
        if len(values) != 1:
            raise TransportError(400)
        return values[0]

    def _request(self):
        if self.path != PATH:
            raise TransportError(404)
        # No forwarded hosts, transfer encodings, duplicate or tenant headers.
        names = [name.lower() for name in self.headers.keys()]
        if self.headers.defects or len(names) != len(set(names)) or set(names) - ALLOWED_HEADERS:
            raise TransportError(400)
        if self._one("Host") != f"{HOST}:{self.server.server_port}":
            raise TransportError(400)
        if self._one("Content-Type") != "application/json":
            raise TransportError(415)
        raw_length = self._one("Content-Length")
        if not re.fullmatch(r"[0-9]{1,9}", raw_length):
            raise TransportError(400)
        length = int(raw_length)
        if length > MAX_BODY:
            raise TransportError(413)
        envelope = {}
        for key, name in AUTH_HEADERS.items():
            try:
                value = self._one(name)
            except TransportError:
                raise TransportError(401) from None
            if key == "timestamp":
                if not re.fullmatch(r"[0-9]{1,16}", value):
                    raise TransportError(401)
                if str(int(value)) != value:
                    raise TransportError(401)
                value = int(value)
            envelope[key] = value
        try:
            body = self.rfile.read(length)
        except (TimeoutError, OSError):
            raise TransportError(400) from None
        if len(body) != length:
            raise TransportError(400)
        return self.server.connector.process(body, envelope,
            expected_tenant=self.server.expected_tenant, method=METHOD, path=PATH)

    def do_POST(self):
        try:
            receipt = self._request()
        except TransportError as exc:
            self.send_error(exc.status or 503)
        except AuthRejected:
            self.send_error(401)
        except ContractError:
            self.send_error(422)
        except EventConflict:
            self.send_error(409)
        except LedgerUnavailable:
            self.send_error(503)
        else:
            self._reply(200, {"result": receipt.result,
                              "idempotent_replay": receipt.idempotent_replay})

    def _method_denied(self):
        self.send_error(405)

    do_GET = do_HEAD = do_PUT = do_DELETE = do_PATCH = do_OPTIONS = _method_denied


@contextmanager
def receiver(connector, expected_tenant):
    server = SyntheticHTTPServer(connector, expected_tenant)
    thread = Thread(target=server.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True)
    thread.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        thread.join(TIMEOUT+1)
        server.server_close()
        if thread.is_alive():
            raise TransportError()


def _headers(envelope):
    return {"Content-Type": "application/json",
            **{name: str(envelope[key]) for key, name in AUTH_HEADERS.items()}}


def send_estimate(port, body, credential, timestamp, *, nonce=None):
    """No arbitrary URL, proxy, redirects or retry loop; result checked locally."""
    if type(port) is not int or not 1 <= port <= 65535:
        raise TransportError()
    # Validate local input before any network I/O.
    expected = estimate_loss(decode_request(body))
    signed = sign_fixture(body, credential, timestamp, str(uuid4()) if nonce is None else nonce)
    conn = http.client.HTTPConnection(HOST, port, timeout=TIMEOUT)
    try:
        conn.request(METHOD, PATH, body=body, headers=_headers(signed))
        response = conn.getresponse()
        if response.status != 200:
            raise TransportError(response.status)
        content_types = response.headers.get_all("Content-Type", [])
        lengths = response.headers.get_all("Content-Length", [])
        if (content_types != ["application/json"] or len(lengths) != 1
                or not re.fullmatch(r"[0-9]{1,9}", lengths[0])
                or int(lengths[0]) > MAX_RESPONSE
                or response.headers.get("Transfer-Encoding") is not None
                or response.headers.get("Content-Encoding") is not None):
            raise TransportError()
        raw = response.read(MAX_RESPONSE + 1)
        if len(raw) != int(lengths[0]):
            raise TransportError()
        def unique(items):
            value = {}
            for k, v in items:
                if k in value:
                    raise TransportError()
                value[k] = v
            return value
        result = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
        if (type(result) is not dict or set(result) != {"result", "idempotent_replay"}
                or type(result["idempotent_replay"]) is not bool
                or json.dumps(result["result"], sort_keys=True) != json.dumps(expected, sort_keys=True)):
            raise TransportError()
        return result
    except (OSError, http.client.HTTPException, UnicodeError, ValueError, RecursionError):
        raise TransportError() from None
    finally:
        conn.close()


def main():
    from pathlib import Path
    import secrets
    import tempfile
    import time
    from app.inna_service_auth import SyntheticCredential, SCOPE
    from app.inna_synthetic_ledger import SyntheticLedger

    fixture = Path(__file__).resolve().parents[1] / "integrations/inna/example.synthetic.json"
    with fixture.open("rb") as stream:
        body = stream.read(MAX_BODY+1)
    now = int(time.time())
    tenant = "synthetic-tenant-a"
    credential = SyntheticCredential("synthetic-http", secrets.token_bytes(32),
                                     tenant, SCOPE, now-1, now+300)
    with tempfile.TemporaryDirectory(prefix="qualityrpa-inna-http-") as tmp:
        db = Path(tmp) / "synthetic-ledger.sqlite"
        nonce = str(uuid4())
        connector = SyntheticLossConnector([credential], SyntheticLedger.create(db), clock=lambda: now)
        with receiver(connector, tenant) as port:
            first = send_estimate(port, body, credential, now, nonce=nonce)
        connector = SyntheticLossConnector([credential], SyntheticLedger(db), clock=lambda: now)
        with receiver(connector, tenant) as port:
            try:
                send_estimate(port, body, credential, now, nonce=nonce)
            except TransportError as exc:
                if exc.status != 401:
                    raise
            else:
                raise RuntimeError("Replay must be rejected")
            second = send_estimate(port, body, credential, now)
        if (first["idempotent_replay"] or not second["idempotent_replay"]
                or first["result"] != second["result"]
                or first["result"]["estimated_total_cost_cents"] != 27000):
            raise RuntimeError("Unexpected synthetic result")
        print("LOOPBACK_HTTP_TRANSPORT=PASS")
        print("HTTP_AUTHENTICATION=PASS")
        print("HTTP_PERSISTENT_REPLAY=PASS")
        print("HTTP_EVENT_IDEMPOTENCY=PASS")
        print("ESTIMATED_TOTAL_COST_CENTS=27000")
    print("LEDGER_SCOPE=DISPOSABLE_SYNTHETIC_SQLITE")
    print("INNA_RUNTIME=NOT_CONNECTED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
