"""HTTP boundary for the local, single-instance synthetic demonstration."""
import os

from starlette.datastructures import MutableHeaders
from starlette.responses import JSONResponse

MAX_BODY_BYTES = 8 * 1024 * 1024  # Includes the existing base64 PNG request.
DEFAULT_HOSTS = "localhost,127.0.0.1"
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
            await send(message)

        async def reject(status, detail):
            await JSONResponse({"detail": detail}, status_code=status)(
                scope, receive, secured_send
            )

        if not self._valid_host(header(b"host")):
            await reject(400, "Invalid host")
            return
        if len(header(b"x-api-key")) > 1 or len(header(b"x-ai-session")) > 1:
            await reject(400, "Ambiguous authentication headers")
            return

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
            if declared > self.max_body:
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
                if len(buffer) + len(chunk) > self.max_body:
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
