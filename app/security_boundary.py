"""HTTP boundary for the local, single-instance synthetic demonstration."""
import os

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

MAX_BODY_BYTES = 8 * 1024 * 1024  # Includes the existing base64 PNG request.
DEFAULT_HOSTS = "localhost,127.0.0.1"
PILOT_ROUTES = frozenset((
    "/health", "/seguranca", "/api/v3/seguranca/login", "/api/v3/seguranca/perfil",
    "/api/v3/seguranca/usuarios", "/api/v3/seguranca/auditoria",
    "/api/v3/seguranca/logout", "/api/v3/seguranca/revogar-sessoes",
))
RBAC_ROUTES = PILOT_ROUTES | frozenset((
    "/api/v3/seguranca/modulos",
    "/api/v3/seguranca/registros/consultar", "/api/v3/seguranca/registros/criar",
    "/api/v3/seguranca/registros/enviar", "/api/v3/seguranca/registros/revisar",
    "/api/v3/seguranca/modulos/auditoria",
))
PILOT_MAX_BODY = 16 * 1024
DASHBOARD_CSP = ("default-src 'none'; script-src 'unsafe-inline'; "
                 "style-src 'unsafe-inline'; connect-src 'self'; "
                 "base-uri 'none'; form-action 'none'; frame-ancestors 'none'")


class LocalSecurityBoundary:
    def __init__(self, app, max_body=MAX_BODY_BYTES, allowed_hosts=None):
        self.app = app
        self.max_body = max_body
        configured = os.getenv("QUALITYRPA_ALLOWED_HOSTS", DEFAULT_HOSTS)
        self.allowed_hosts = (
            {host.strip().lower() for host in configured.split(",") if host.strip()}
            if allowed_hosts is None else set(allowed_hosts)
        )

    def _valid_host(self, values):
        if len(values) != 1:
            return False
        try:
            host = values[0].decode("ascii").lower()
            name, separator, port = host.partition(":")
            return (name in self.allowed_hosts and
                    (not separator or (port.isascii() and port.isdecimal()
                                      and len(port) <= 5 and 1 <= int(port) <= 65535)))
        except (UnicodeDecodeError, ValueError):
            return False

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            if scope["type"] == "websocket" and os.getenv("QUALITYRPA_IDENTITY_MODE", "legacy_demo") != "legacy_demo":
                await send({"type":"websocket.close","code":1008})
                return
            await self.app(scope, receive, send)
            return

        raw_headers = scope.get("headers", [])
        def header(name):
            return [value for key, value in raw_headers if key.lower() == name]

        async def secured_send(message):
            if message["type"] == "http.response.start":
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
                headers["X-Frame-Options"] = "DENY"
                headers["Referrer-Policy"] = "no-referrer"
                if os.getenv("QUALITYRPA_IDENTITY_MODE") in {"pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot"}:
                    headers["Cross-Origin-Resource-Policy"] = "same-origin"
                    headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
                    headers["X-Robots-Tag"] = "noindex, nofollow"
            await send(message)

        async def reject(status, detail):
            await JSONResponse({"detail": detail}, status_code=status)(
                scope, receive, secured_send
            )

        if not self._valid_host(header(b"host")):
            await reject(400, "Invalid host")
            return
        mode = os.getenv("QUALITYRPA_IDENTITY_MODE", "legacy_demo")
        if mode not in {"legacy_demo", "pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot"}:
            await reject(503, "Invalid access mode")
            return
        path = scope.get("path", "")
        if mode == "legacy_demo" and (path == "/seguranca" or path.startswith("/api/v3/seguranca/")):
            await reject(404, "Not found")
            return
        if mode in {"pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot"}:
            # Do not publish this HTTP-only pilot or give a tenant access to the
            # globally scoped legacy business APIs. Reject proxy-forwarded and
            # non-loopback traffic, and deny new routes until explicitly reviewed.
            client = scope.get("client")
            host = header(b"host")[0].decode("ascii").lower().partition(":")[0]
            if (not client or client[0] not in {"127.0.0.1", "::1"} or host not in {"localhost","127.0.0.1"}
                    or any(header(name) for name in (b"forwarded", b"x-forwarded-for", b"x-forwarded-host", b"x-forwarded-proto"))):
                await reject(403, "Local pilot only")
                return
            if path not in (RBAC_ROUTES if mode in {"rbac_pilot","zero_trust_pilot"} else PILOT_ROUTES):
                await reject(404, "Not found")
                return
            if mode == "zero_trust_pilot" and any(
                    key.lower().startswith(b"x-forwarded-") or key.lower() in {
                        b"x-tenant-id", b"x-tenant", b"x-company-id", b"x-user-id",
                        b"x-role", b"x-authenticated-user", b"x-real-ip", b"cookie"}
                    for key,_ in raw_headers):
                await reject(400, "Untrusted identity context")
                return
            if scope.get("query_string"):
                await reject(400, "Query parameters not permitted")
                return
            origins = header(b"origin")
            expected_origin = b"http://" + header(b"host")[0].lower()
            if origins and (len(origins) != 1 or origins[0].lower() != expected_origin):
                await reject(403, "Cross-origin request denied")
                return
            if header(b"x-api-key"):
                await reject(400, "Integration key not permitted in identity pilot")
                return
        if (len(header(b"x-api-key")) > 1 or len(header(b"x-ai-session")) > 1
                or len(header(b"authorization")) > 1):
            await reject(400, "Ambiguous authentication headers")
            return

        max_body = min(self.max_body, PILOT_MAX_BODY) if mode in {"pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot"} else self.max_body
        lengths = header(b"content-length")
        transfers = header(b"transfer-encoding")
        declared = None
        if len(lengths) > 1 or (lengths and transfers):
            await reject(400, "Ambiguous request length")
            return
        if lengths:
            raw = lengths[0]
            if not raw.isdigit() or len(raw) > 12:
                await reject(400, "Invalid request length")
                return
            declared = int(raw)
            if declared > max_body:
                await reject(413, "Request too large")
                return

        # Read bounded request bodies before passing them to FastAPI. This
        # checks chunked requests too, rather than trusting Content-Length.
        if lengths or transfers or scope["method"] in {"POST", "PUT", "PATCH", "DELETE"}:
            buffer = bytearray()
            while True:
                message = await receive()
                if message["type"] == "http.disconnect":
                    return
                if message["type"] != "http.request":
                    await reject(400, "Invalid request")
                    return
                chunk = message.get("body", b"")
                if len(buffer) + len(chunk) > max_body:
                    await reject(413, "Request too large")
                    return
                buffer.extend(chunk)
                if not message.get("more_body", False):
                    break
            if declared is not None and len(buffer) != declared:
                await reject(400, "Invalid request length")
                return
            body = bytes(buffer)
            del buffer
            delivered = False

            async def replay():
                nonlocal delivered, body
                if delivered:
                    return await receive()
                delivered = True
                message = {"type": "http.request", "body": body, "more_body": False}
                body = b""
                return message

            await self.app(scope, replay, secured_send)
        else:
            await self.app(scope, receive, secured_send)
