"""Opt-in Chromium against the real synthetic Uvicorn runtime; no fixture HTTP responses.

Requires existing Playwright and Chromium. No installations, external endpoints,
staging, production, or real customer data. Run from the repository:
CHROMIUM_EXECUTABLE=/path/to/chromium python -m scripts.portal_real_browser_smoke
"""
import os
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

from app.portal import MODULE_PATHS
from scripts import ci_runtime_smoke

SUMMARY = "/api/v3/gestao/resumo"


def allowed_request(base, url, method):
    target, origin = urlsplit(url), urlsplit(base)
    if origin.scheme != "http" or origin.hostname != "127.0.0.1" or origin.port is None:
        return False
    if method != "GET" or (target.scheme, target.netloc) != (origin.scheme, origin.netloc):
        return False
    if target.path == SUMMARY:
        try:
            pairs = parse_qsl(target.query, keep_blank_values=True, strict_parsing=True)
        except ValueError:
            return False
        keys = [name for name, _ in pairs]
        return len(keys) == len(set(keys)) and set(keys) in ({"data_referencia"}, {"data_referencia", "equipamento"})
    return target.path in ("/central", "/dashboard") and not target.query


def verify_browser(browser, base, key):
    from playwright.sync_api import expect

    context = browser.new_context(viewport={"width": 1440, "height": 1000}, service_workers="block")
    blocked = []
    errors = []
    try:
        page = context.new_page()
        page.on("pageerror", lambda error: errors.append(type(error).__name__))

        def route_request(route):
            request = route.request
            if not allowed_request(base, request.url, request.method) or key in request.url:
                # Chromium may request a favicon. Deny it without treating it as application traffic.
                parsed = urlsplit(request.url)
                if (parsed.scheme, parsed.netloc, parsed.path) != ("http", urlsplit(base).netloc, "/favicon.ico"):
                    blocked.append("OUT_OF_SCOPE_REQUEST")
                route.abort()
            else:
                route.continue_()  # Real Uvicorn response, never fixture fulfillment.

        context.route("**/*", route_request)
        response = page.goto(base + "/central", wait_until="domcontentloaded")
        assert response and response.status == 200
        assert response.headers.get("cache-control") == "no-store"
        assert "frame-ancestors 'none'" in response.headers.get("content-security-policy", "")
        expect(page.locator(".module:visible")).to_have_count(len(MODULE_PATHS))
        expect(page.locator("#sources")).to_have_text("—")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.locator("#search").fill("manutencao")
        expect(page.get_by_role("link", name="Planejamento de manutenção (PCM)", exact=False)).to_be_visible()
        page.locator("#search").fill("")
        page.locator("#date").fill("2026-12-29")
        page.locator("#equipment").fill("DEMO-M1")
        page.locator("#key").fill(key)
        with page.expect_response(lambda r: urlsplit(r.url).path == SUMMARY) as result:
            page.locator("#refresh").click()
        assert result.value.status == 200
        report = result.value.json()
        assert report["somente_leitura"] and not report["acao_autorizada"]
        assert report["fontes_disponiveis"] == report["fontes_total"] == 19
        expect(page.locator("#sources")).to_have_text("19/19")
        expect(page.locator("#oee")).to_have_text("81,25%")
        expect(page.locator("#sla")).to_have_text("100%")
        expect(page.locator("#skills")).to_have_text("50%")
        page.locator("#key").fill("invalid")
        with page.expect_response(lambda r: urlsplit(r.url).path == SUMMARY) as denied:
            page.locator("#refresh").click()
        assert denied.value.status == 401
        expect(page.locator("#status")).to_contain_text("Chave local incorreta")
        expect(page.locator("#sources")).to_have_text("—")
        expect(page.locator("#oee")).to_have_text("—")
        assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")
        page.get_by_role("link", name="Painel industrial", exact=True).click()
        expect(page.get_by_role("heading", name="Visão geral industrial")).to_be_visible()
        expect(page.locator("#key")).to_have_value("")
        expect(page.get_by_role("link", name="Central de módulos", exact=True)).to_be_visible()
        page.get_by_role("link", name="Central de módulos", exact=True).click()
        expect(page.locator(".module:visible")).to_have_count(len(MODULE_PATHS))
        expect(page.locator("#key")).to_have_value("")
        page.set_viewport_size({"width": 390, "height": 844})
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        expect(page.locator(".module:visible")).to_have_count(len(MODULE_PATHS))
        assert not blocked, blocked
        assert not errors, errors
    finally:
        context.close()


def main():
    from playwright.sync_api import sync_playwright
    with sync_playwright() as p:
        executable = Path(os.environ.get("CHROMIUM_EXECUTABLE") or p.chromium.executable_path)
        if not executable.is_file():
            raise RuntimeError("CHROMIUM_EXECUTABLE_UNAVAILABLE")
        # Launch first: missing/broken Chromium must not start the backend.
        browser = p.chromium.launch(executable_path=str(executable), headless=True)
        try:
            ci_runtime_smoke.main(after_verify=lambda base, key: verify_browser(browser, base, key))
        finally:
            browser.close()
    print("PORTAL_REAL_BROWSER=PASS")
    print("PORTAL_REAL_BACKEND=PASS")
    print("PORTAL_BROWSER_ORIGIN=LOOPBACK_ONLY")
    print("STAGING_DEPLOYMENT=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
