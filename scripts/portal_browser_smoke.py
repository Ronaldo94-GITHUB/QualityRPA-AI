"""Optional browser regression with synthetic HTTP fixtures; no real data.

Run from the repository with Playwright and Chromium already available:
    python scripts/portal_browser_smoke.py
This is separate from the application's runtime requirements and CI HTTP smoke.
"""
import json
import os
from pathlib import Path
import sys
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright, expect

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from app.portal import MODULE_PATHS, render_portal
from app.security_boundary import DASHBOARD_CSP

ORIGIN = "http://127.0.0.1:8129"


def main():
    html = render_portal()
    key = "fixture-" + "x" * 40
    state = {"status": 200, "requests": 0}
    report = {
        "modo": "simulacao_local", "somente_leitura": True, "acao_autorizada": False,
        "fontes_disponiveis": 4, "fontes_total": 19, "capturado_em": "2026-12-28T12:00:00Z",
        "modulos": {
            "estoque": {"status": "disponivel", "indicadores": {"abaixo_minimo": 0}},
            "ordens_servico": {"status": "arquivo_ausente", "indicadores": {}},
            "industrial": {"status": "disponivel", "indicadores": {"ultimo_oee_pct": 81.25}},
            "administrativo": {"status": "disponivel", "indicadores": {"sla_pct": None}},
            "competencias": {"status": "disponivel", "indicadores": {"competencias_cobertura_pct": 50}},
        },
    }

    def respond(route):
        req = route.request
        url = urlparse(req.url)
        assert f"{url.scheme}://{url.netloc}" == ORIGIN, "External request"
        if url.path == "/central":
            route.fulfill(status=200, body=html, content_type="text/html; charset=utf-8",
                          headers={"Content-Security-Policy": DASHBOARD_CSP, "Cache-Control": "no-store"})
        elif url.path == "/api/v3/gestao/resumo":
            state["requests"] += 1
            assert req.method == "GET" and req.post_data is None and key not in req.url
            assert req.headers.get("x-api-key") in (key, "invalid")
            assert "data_referencia=" in url.query
            if state["status"] == "network":
                route.abort()
            else:
                route.fulfill(status=state["status"], body=json.dumps(report), content_type="application/json")
        else:
            route.abort()

    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=os.getenv("CHROMIUM_EXECUTABLE") or None,
                                    headless=True)
        page = browser.new_page(viewport={"width": 1440, "height": 1000})
        errors = []
        page.on("pageerror", lambda error: errors.append(str(error)))
        page.route("**/*", respond)
        page.goto(ORIGIN + "/central")
        expect(page.locator(".module:visible")).to_have_count(len(MODULE_PATHS))
        expect(page.locator("#sources")).to_have_text("—")
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        page.locator("#search").fill("manutencao")
        expect(page.get_by_role("link", name="Planejamento de manutenção (PCM)", exact=False)).to_be_visible()
        assert 0 < page.locator(".module:visible").count() < len(MODULE_PATHS)
        page.locator("#search").fill("zzzz")
        expect(page.locator("#empty")).to_be_visible()
        page.locator("#search").fill("")
        page.locator("#area").select_option("g4")
        expect(page.locator(".module:visible")).to_have_count(4)
        page.locator("#area").select_option("")
        page.locator("#key").fill(key)
        page.locator("#refresh").click()
        expect(page.locator("#sources")).to_have_text("4/19")
        expect(page.locator("#stock")).to_have_text("0")
        expect(page.locator("#orders")).to_have_text("—")
        expect(page.locator("#orders-note")).to_have_text("Fonte indisponível")
        expect(page.locator("#sla-note")).to_have_text("Sem dados para o indicador")
        expect(page.locator("#skills")).to_have_text("50%")
        expect(page.locator("#oee-note")).to_have_text("Informe um equipamento")
        page.locator("#equipment").fill("DEMO-M1")
        expect(page.locator("#sources")).to_have_text("—")
        page.locator("#refresh").click()
        expect(page.locator("#oee")).to_have_text("81,25%")
        if os.getenv("PORTAL_SCREENSHOT_DIR"):
            page.screenshot(path=str(Path(os.environ["PORTAL_SCREENSHOT_DIR"]) / "portal-desktop.png"), full_page=True)
        page.locator("#key").fill("invalid")
        state["status"] = 401
        page.locator("#refresh").click()
        expect(page.locator("#status")).to_contain_text("Chave local incorreta")
        expect(page.locator("#oee")).to_have_text("—")
        page.locator("#key").fill(key)
        state["status"] = "network"
        page.locator("#refresh").click()
        expect(page.locator("#status")).to_contain_text("Não foi possível")
        expect(page.locator("#sources")).to_have_text("—")
        state["status"] = 503
        page.locator("#refresh").click()
        expect(page.locator("#status")).to_contain_text("indisponível")
        assert page.evaluate("localStorage.length === 0 && sessionStorage.length === 0 && document.cookie === ''")
        page.reload()
        expect(page.locator("#key")).to_have_value("")
        assert state["requests"] == 5
        page.set_viewport_size({"width": 390, "height": 844})
        expect(page.locator(".module:visible")).to_have_count(len(MODULE_PATHS))
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        if os.getenv("PORTAL_SCREENSHOT_DIR"):
            page.screenshot(path=str(Path(os.environ["PORTAL_SCREENSHOT_DIR"]) / "portal-mobile.png"), full_page=True)
        assert not errors, errors
        browser.close()
    print("PORTAL_BROWSER_FIXTURE=PASS")
    print("PORTAL_DESKTOP_MOBILE_LAYOUT=PASS")
    print("PORTAL_API_RUNTIME_SCOPE=MOCKED_READ_ONLY")


if __name__ == "__main__":
    main()
