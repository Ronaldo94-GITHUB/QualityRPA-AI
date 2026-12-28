"""IND21 catalogue and HTTP navigation, without any external service."""
import os
import re
import unittest
from html.parser import HTMLParser
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.portal import GROUPS, MODULE_PATHS, module_page, render_portal
from app.executive import SOURCES


class PortalMarkup(HTMLParser):
    def __init__(self, html):
        super().__init__()
        self.modules = []
        self.ids = []
        self.external = []
        self.feed(html)

    def handle_starttag(self, tag, attrs):
        attrs = dict(attrs)
        if "id" in attrs:
            self.ids.append(attrs["id"])
        if tag == "a" and attrs.get("class") == "module":
            self.modules.append(attrs["href"])
        for attr in ("href", "src", "action"):
            if attrs.get(attr, "").startswith(("http:", "https:", "//")):
                self.external.append(attrs[attr])


class PortalTests(unittest.TestCase):
    def setUp(self):
        self.client = TestClient(app, base_url="http://127.0.0.1")
        self.addCleanup(self.client.close)

    def test_catalogue_complete_and_unique(self):
        # Compare against all existing HTML routes, not merely a hardcoded count.
        actual = {route.path for route in app.routes
                  if getattr(getattr(route, "response_class", None), "__name__", None) == "HTMLResponse"}
        self.assertEqual(set(MODULE_PATHS), actual - {"/central", "/seguranca"})
        self.assertEqual(len(set(MODULE_PATHS)), len(MODULE_PATHS))
        self.assertEqual(len(GROUPS), 6)

    def test_markup_and_no_external_dependencies(self):
        html = render_portal()
        parsed = PortalMarkup(html)
        self.assertEqual(tuple(parsed.modules), MODULE_PATHS)
        self.assertEqual(len(parsed.ids), len(set(parsed.ids)))
        self.assertFalse(parsed.external)
        self.assertNotIn("@@", html)
        self.assertIn('type="password"', html)
        self.assertNotRegex(html, r"localStorage|sessionStorage|innerHTML|document\.cookie")
        self.assertIn('method:"GET"', html)
        self.assertIn('credentials:"omit"', html)
        self.assertIn('redirect:"error"', html)
        self.assertIn('aria-live="polite"', html)
        self.assertIn('prefers-reduced-motion', html)

    def test_all_modules_return_to_central_and_keep_security_headers(self):
        for path in ("/central", *MODULE_PATHS):
            with self.subTest(path=path):
                response = self.client.get(path)
                self.assertEqual(response.status_code, 200)
                self.assertEqual(response.headers["cache-control"], "no-store")
                self.assertEqual(response.headers["x-frame-options"], "DENY")
                self.assertEqual(response.headers["referrer-policy"], "no-referrer")
                self.assertEqual(response.headers["x-content-type-options"], "nosniff")
                csp = response.headers["content-security-policy"]
                for directive in ("default-src 'none'", "connect-src 'self'", "form-action 'none'", "frame-ancestors 'none'"):
                    self.assertIn(directive, csp)
                if path != "/central":
                    self.assertEqual(response.text.count('href="/central"'), 1)

    def test_return_link_does_not_modify_original_templates(self):
        for file in Path("app").glob("*.html"):
            if file.name in {"portal.html", "identity.html"}:
                continue
            with self.subTest(file=file.name):
                original = file.read_text(encoding="utf-8")
                rendered = module_page(file.name)
                # Exactly one static anchor inserted; embedded scripts unchanged.
                restored, count = re.subn(r'<a href="/central"[^>]*>Central de módulos</a>', "", rendered)
                self.assertEqual(count, 1)
                self.assertEqual(restored, original)

    def test_public_catalogue_does_not_expose_protected_data(self):
        with TemporaryDirectory() as directory:
            env = {k: v for k, v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
            key = "synthetic-" + "x" * 40
            env["QUALITYRPA_INTEGRATION_KEY"] = key
            for variable, _, _ in SOURCES.values():
                env[variable] = str(Path(directory) / (variable + ".sqlite"))
            with patch.dict(os.environ, env, clear=True):
                response = self.client.get("/central")
                self.assertEqual(response.status_code, 200)
                self.assertNotIn(key, response.text)
                url = "/api/v3/gestao/resumo?data_referencia=2026-12-28"
                self.assertEqual(self.client.get(url).status_code, 401)
                self.assertEqual(self.client.get(url, headers={"X-API-Key": "wrong"}).status_code, 401)
                result = self.client.get(url, headers={"X-API-Key": key})
                self.assertEqual(result.status_code, 200)
                data = result.json()
                self.assertEqual(data["fontes_disponiveis"], 0)
                self.assertEqual(data["fontes_total"], len(SOURCES))
                self.assertTrue(data["somente_leitura"])
                self.assertFalse(data["acao_autorizada"])
                self.assertTrue(all(not m["indicadores"] for m in data["modulos"].values()))
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_invalid_host_rejected(self):
        self.assertEqual(self.client.get("/central", headers={"Host": "invalid.example"}).status_code, 400)
