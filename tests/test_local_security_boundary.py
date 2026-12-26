import asyncio
import os
import unittest
from unittest.mock import patch

from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from app.security_boundary import LocalSecurityBoundary, MAX_BODY_BYTES


class BoundaryTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        app.add_middleware(LocalSecurityBoundary, max_body=256, allowed_hosts={"localhost", "127.0.0.1", "testserver"})

        @app.post("/echo")
        async def echo(request: Request):
            return {"size": len(await request.body())}

        @app.get("/ok")
        async def ok():
            return {"ok": True}

        self.client = TestClient(app)

    def test_host_and_port(self):
        for host in ("localhost:8000", "127.0.0.1:8000", "testserver"):
            with self.subTest(host=host):
                self.assertEqual(self.client.get("/ok", headers={"Host": host}).status_code, 200)
        for host in ("external.example", "localhost.example", "localhost:abc", "localhost:99999"):
            with self.subTest(host=host):
                self.assertEqual(self.client.get("/ok", headers={"Host": host}).status_code, 400)

    def test_cache_and_security_headers(self):
        for response in (self.client.get("/ok"), self.client.get("/missing"),
                         self.client.get("/ok", headers={"Host": "external.example"})):
            self.assertEqual(response.headers["cache-control"], "no-store")
            self.assertEqual(response.headers["x-content-type-options"], "nosniff")
            self.assertEqual(response.headers["x-frame-options"], "DENY")
            self.assertEqual(response.headers["referrer-policy"], "no-referrer")

    def test_body_size_and_valid_body(self):
        self.assertEqual(self.client.post("/echo", content=b"a" * 256).json(), {"size": 256})
        self.assertEqual(self.client.post("/echo", content=b"a" * 257).status_code, 413)
        self.assertEqual(self.client.post("/echo", json={"foo": "bar"}).status_code, 200)
        self.assertGreater(MAX_BODY_BYTES, 6990508 + 1024)

    def test_chunked_body(self):
        async def check(chunks, expected):
            calls = []
            async def endpoint(scope, receive, send):
                body = await receive()
                calls.append(body["body"])
                await send({"type": "http.response.start", "status": 200, "headers": []})
                await send({"type": "http.response.body", "body": b""})
            middleware = LocalSecurityBoundary(endpoint, max_body=6, allowed_hosts={"localhost"})
            messages = iter(
                {"type": "http.request", "body": chunk, "more_body": i < len(chunks) - 1}
                for i, chunk in enumerate(chunks)
            )
            sent = []
            async def receive():
                return next(messages)
            async def send(message):
                sent.append(message)
            await middleware({"type": "http", "method": "POST", "headers": [
                (b"host", b"localhost"), (b"transfer-encoding", b"chunked")
            ]}, receive, send)
            self.assertEqual(sent[0]["status"], expected)
            self.assertEqual(calls, [b"".join(chunks)] if expected == 200 else [])
        asyncio.run(check([b"abc", b"def"], 200))
        asyncio.run(check([b"abc", b"defg"], 413))

    def test_ambiguous_headers(self):
        for headers in (
            [("X-API-Key", "a"), ("X-API-Key", "b")],
            [("X-AI-Session", "a"), ("X-AI-Session", "b")],
            [("Host", "localhost"), ("Host", "external.example")],
        ):
            self.assertEqual(self.client.get("/ok", headers=headers).status_code, 400)

    def test_impossible_length(self):
        self.assertEqual(self.client.post("/echo", content=b"a", headers={"Content-Length": "3"}).status_code, 400)
        self.assertEqual(self.client.post("/echo", content=b"a", headers={"Content-Length": "1000"}).status_code, 413)

    def test_default_host_allowlist(self):
        with patch.dict(os.environ, {}, clear=True):
            wrapper = LocalSecurityBoundary(lambda *_: None)
            self.assertEqual(wrapper.allowed_hosts, {"localhost", "127.0.0.1"})


class IntegratedBoundaryTests(unittest.TestCase):
    def test_all_v2_route_authentication_without_touching_storage(self):
        from app.main import app
        client = TestClient(app)
        paths = set()
        with patch.dict(os.environ, {"QUALITYRPA_INTEGRATION_KEY": "x" * 48}):
            for route in app.routes:
                if not route.path.startswith("/api/v2/"):
                    continue
                path = route.path.replace("{identifier}", "a" * 32)
                for method in route.methods or []:
                    with self.subTest(method=method, path=path):
                        kwargs = {"json": {}} if method == "POST" else {}
                        self.assertEqual(client.request(method, path, **kwargs).status_code, 401)
                        self.assertEqual(client.request(method, path, headers={"X-API-Key": "wrong"}, **kwargs).status_code, 401)
                        paths.add((method, path))
        self.assertGreaterEqual(len(paths), 30)

    def test_validation_does_not_echo_input(self):
        from app.main import app
        with patch.dict(os.environ, {"QUALITYRPA_INTEGRATION_KEY": "x" * 48}):
            response = TestClient(app).post("/api/v2/triagem", headers={"X-API-Key": "x" * 48},
                                            json={"sensitive-field-SYNTHETIC": "SYNTHETIC-PRIVATE-PAYLOAD"})
            self.assertEqual(response.status_code, 422)
            self.assertNotIn("SYNTHETIC", response.text)
            self.assertEqual(response.headers["cache-control"], "no-store")

    def test_dashboard_policy(self):
        from app.main import app
        client = TestClient(app)
        for path in ("/dashboard", "/documentos", "/erp", "/agentes", "/orquestrador",
                     "/conhecimento", "/inteligencia", "/automacao"):
            with self.subTest(path=path):
                response = client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertIn("frame-ancestors 'none'", response.headers["content-security-policy"])
                self.assertEqual(response.headers["cache-control"], "no-store")
