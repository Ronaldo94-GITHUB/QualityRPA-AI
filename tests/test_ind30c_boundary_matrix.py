"""Adversarial ASGI component matrix; no sockets, users or business records."""
import json
import os
import unittest
from unittest.mock import patch

from app.security_boundary import LocalSecurityBoundary, PILOT_MAX_BODY

MODES = ("pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot")
PROFILE = "/api/v3/seguranca/perfil"
LOGIN = "/api/v3/seguranca/login"


class BoundaryMatrix(unittest.IsolatedAsyncioTestCase):
    async def invoke(self, *, mode="zero_trust_pilot", path=PROFILE,
                     headers=None, query=b"", peer=("127.0.0.1", 50000),
                     method="GET", messages=None, scope_type="http"):
        forwarded = []
        sent = []
        pending = iter(messages or [{"type": "http.request", "body": b"", "more_body": False}])

        async def receive():
            return next(pending, {"type": "http.disconnect"})

        async def send(message):
            sent.append(message)

        async def downstream(scope, recv, output):
            forwarded.append(scope["path"])
            if method == "POST":
                forwarded.append((await recv()).get("body"))
            await output({"type": "http.response.start", "status": 200, "headers": []})
            await output({"type": "http.response.body", "body": b"synthetic"})

        scope = {"type": scope_type, "method": method, "path": path,
                 "query_string": query, "client": peer,
                 "headers": headers if headers is not None else [(b"host", b"127.0.0.1")]}
        with patch.dict(os.environ, {"QUALITYRPA_IDENTITY_MODE": mode}):
            boundary = LocalSecurityBoundary(downstream, allowed_hosts={"127.0.0.1", "localhost"})
            await boundary(scope, receive, send)
        return forwarded, sent

    async def deny(self, expected, **kwargs):
        forwarded, sent = await self.invoke(**kwargs)
        self.assertFalse(forwarded, "Denied request reached application")
        self.assertEqual(sent[0]["status"], expected)
        self.assertEqual(dict(sent[0]["headers"])[b"cache-control"], b"no-store")
        self.assertEqual(dict(sent[0]["headers"])[b"x-content-type-options"], b"nosniff")
        self.assertEqual(dict(sent[0]["headers"])[b"x-frame-options"], b"DENY")
        self.assertEqual(dict(sent[0]["headers"])[b"referrer-policy"], b"no-referrer")
        body = json.loads(sent[1]["body"])
        self.assertEqual(set(body), {"detail"})
        self.assertNotIn("marker", str(body))

    async def test_cross_mode_legacy_route_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(404, mode=mode, path="/processar")

    async def test_cross_mode_missing_or_remote_peer(self):
        for mode in MODES:
            for peer in (None, ("192.0.2.1", 50000)):
                with self.subTest(mode=mode, peer=peer):
                    await self.deny(403, mode=mode, peer=peer)

    async def test_cross_mode_forwarded_headers(self):
        for mode in MODES:
            for name in (b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-forwarded-proto"):
                with self.subTest(mode=mode, header=name):
                    await self.deny(403, mode=mode, headers=[(b"host", b"127.0.0.1"), (name, b"marker")])

    async def test_cross_mode_query_context_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(400, mode=mode, query=b"tenant=marker")

    async def test_cross_mode_origin_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(403, mode=mode, headers=[(b"host", b"127.0.0.1"), (b"origin", b"http://marker.invalid")])

    async def test_cross_mode_duplicate_origin_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(403, mode=mode, headers=[(b"host", b"127.0.0.1"), (b"origin", b"http://127.0.0.1"), (b"origin", b"http://127.0.0.1")])

    async def test_cross_mode_legacy_key_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(400, mode=mode, headers=[(b"host", b"127.0.0.1"), (b"x-api-key", b"marker")])

    async def test_cross_mode_duplicate_authorization_denied(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                await self.deny(400, mode=mode, headers=[(b"host", b"127.0.0.1"), (b"authorization", b"Bearer marker"), (b"authorization", b"Bearer marker")])

    async def test_zero_trust_untrusted_identity_context(self):
        for name in (b"x-tenant-id", b"x-tenant", b"x-company-id", b"x-user-id",
                     b"x-role", b"x-authenticated-user", b"x-real-ip", b"cookie", b"x-forwarded-port"):
            with self.subTest(header=name):
                await self.deny(400, headers=[(b"host", b"127.0.0.1"), (name, b"marker")])

    async def test_ambiguous_host(self):
        await self.deny(400, headers=[(b"host", b"localhost"), (b"host", b"127.0.0.1")])

    async def test_unknown_mode(self):
        await self.deny(503, mode="marker")

    async def test_legacy_cannot_access_identity(self):
        await self.deny(404, mode="legacy_demo")

    async def test_unreviewed_rbac_route_in_early_pilot(self):
        for mode in ("pilot", "mfa_pilot"):
            with self.subTest(mode=mode):
                await self.deny(404, mode=mode, path="/api/v3/seguranca/modulos")

    async def test_oversize_declared_body(self):
        await self.deny(413, path=LOGIN, method="POST",
                        headers=[(b"host", b"127.0.0.1"), (b"content-length", str(PILOT_MAX_BODY + 1).encode())])

    async def test_oversize_streamed_body(self):
        await self.deny(413, path=LOGIN, method="POST",
                        headers=[(b"host", b"127.0.0.1"), (b"transfer-encoding", b"chunked")],
                        messages=[{"type": "http.request", "body": b"a"*PILOT_MAX_BODY, "more_body": True},
                                  {"type": "http.request", "body": b"b", "more_body": False}])

    async def test_conflicting_content_lengths(self):
        await self.deny(400, path=LOGIN, method="POST",
                        headers=[(b"host", b"127.0.0.1"), (b"content-length", b"1"), (b"content-length", b"2")])

    async def test_conflicting_framing(self):
        await self.deny(400, path=LOGIN, method="POST",
                        headers=[(b"host", b"127.0.0.1"), (b"content-length", b"1"), (b"transfer-encoding", b"chunked")])

    async def test_declared_body_mismatch(self):
        await self.deny(400, path=LOGIN, method="POST",
                        headers=[(b"host", b"127.0.0.1"), (b"content-length", b"2")],
                        messages=[{"type": "http.request", "body": b"a", "more_body": False}])

    async def test_disconnect_never_dispatches(self):
        forwarded, sent = await self.invoke(path=LOGIN, method="POST",
                                           messages=[{"type": "http.disconnect"}])
        self.assertFalse(forwarded)
        self.assertFalse(sent)

    async def test_pilot_websocket_denies(self):
        for mode in MODES:
            with self.subTest(mode=mode):
                forwarded, sent = await self.invoke(mode=mode, scope_type="websocket")
                self.assertFalse(forwarded)
                self.assertEqual(sent, [{"type": "websocket.close", "code": 1008}])

    async def test_exact_allowed_request_preserves_body(self):
        forwarded, sent = await self.invoke(path=LOGIN, method="POST",
                                           headers=[(b"host", b"127.0.0.1"), (b"content-length", b"3"), (b"origin", b"http://127.0.0.1")],
                                           messages=[{"type": "http.request", "body": b"a", "more_body": True},
                                                     {"type": "http.request", "body": b"bc", "more_body": False}])
        self.assertEqual(forwarded, [LOGIN, b"abc"])
        self.assertEqual(sent[0]["status"], 200)
        self.assertEqual(dict(sent[0]["headers"])[b"cross-origin-resource-policy"], b"same-origin")
        self.assertEqual(dict(sent[0]["headers"])[b"cache-control"], b"no-store")


if __name__ == "__main__":
    unittest.main()
