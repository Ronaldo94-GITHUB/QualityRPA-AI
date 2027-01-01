# B19-F — real browser acceptance preparation

Candidate only. Requires an already installed compatible Playwright/Chromium and the project's existing reviewed dependency inventory.

Run `python -m scripts.portal_real_browser_smoke` with CHROMIUM_EXECUTABLE pointing to the reviewed local executable. Browser launch is required before any backend startup. Existing runtime smoke seeds only a disposable database, starts Uvicorn on an ephemeral loopback port, verifies the real HTTP contract and invokes the optional browser callback before process cleanup. This new callback is opt-in; original CI command and default behavior remain unchanged.

Browser checks real server HTML, read-only summary API, authenticated metrics on synthetic data, invalid key denial and stale value removal, source count, navigation to industrial dashboard and return to the portal, desktop/mobile portal overflow, lack of browser persistence, and same-origin GET allowlist. No request fulfillment, mock network response, external API, customer data, staging or production. Not an individual MFA/RBAC or real HTTPS staging certification; those remain separate.

Current environment: exact six baseline source blobs validated; the original mocked-response Chromium smoke could not launch because the system Chromium wrapper had no executable and Playwright had no bundled Chromium. The real browser test remains NOT EXECUTED until a compatible browser is available. Do not report PASS based on unit tests.

STAGING_DEPLOYMENT=BLOCKED
PRODUCTION_PROMOTION=BLOCKED

Local preparation verification: 5 boundary unit tests PASS, original JavaScript fixture and stale-response denial PASS, missing browser fails closed before server startup, compilation PASS. A browser session has not run successfully in this environment.
