import unittest
from scripts.portal_real_browser_smoke import allowed_request

BASE = "http://127.0.0.1:12345"


class BrowserBoundaryTests(unittest.TestCase):
    def test_allowed_real_read_only_routes(self):
        for path in ("/central", "/dashboard", "/api/v3/gestao/resumo?data_referencia=2026-12-29", "/api/v3/gestao/resumo?data_referencia=2026-12-29&equipamento=DEMO-M1"):
            with self.subTest(path=path):
                self.assertTrue(allowed_request(BASE, BASE + path, "GET"))

    def test_deny_non_read_only_methods(self):
        for method in ("POST", "PUT", "DELETE", "PATCH", "HEAD"):
            with self.subTest(method=method):
                self.assertFalse(allowed_request(BASE, BASE + "/api/v3/gestao/resumo", method))

    def test_deny_external_and_other_local_origins(self):
        for url in ("https://example.invalid/central", "http://127.0.0.1:12346/central", "http://localhost:12345/central"):
            with self.subTest(url=url):
                self.assertFalse(allowed_request(BASE, url, "GET"))

    def test_deny_unreviewed_paths_and_parameters(self):
        for url in ("/central?secret=test", "/api/v3/estoque/materiais", "/docs", "/admin", "/favicon.ico", "/api/v3/gestao/resumo?data_referencia=2026-12-29&key=test", "/api/v3/gestao/resumo?data_referencia=2026-12-29&data_referencia=2026-12-30"):
            with self.subTest(url=url):
                self.assertFalse(allowed_request(BASE, BASE + url, "GET"))

    def test_require_loopback_origin(self):
        self.assertFalse(allowed_request("https://example.invalid", "https://example.invalid/central", "GET"))


if __name__ == "__main__":
    unittest.main()
