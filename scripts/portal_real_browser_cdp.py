"""Run the real local backend smoke, followed by the dependency-free CDP browser probe."""
import json
import os
from pathlib import Path
import subprocess
from scripts import ci_runtime_smoke


def main():
    configured = os.environ.get("CHROMIUM_EXECUTABLE")
    if not configured:
        raise RuntimeError("BROWSER_EXECUTABLE_REQUIRED")
    browser = Path(configured)
    if not browser.is_absolute() or not browser.is_file() or not os.access(browser, os.X_OK):
        raise RuntimeError("BROWSER_EXECUTABLE_UNAVAILABLE")
    script = Path(__file__).with_name("portal_real_browser_cdp.js")
    # No secrets in command-line arguments or the shell; only ephemeral demo key over stdin.
    def after_verify(base, key):
        subprocess.run(["node", str(script), str(browser)], input=json.dumps({"base": base, "key": key}),
                       text=True, timeout=180, check=True)
    ci_runtime_smoke.main(after_verify=after_verify)
    print("B19F_REAL_BROWSER_ACCEPTANCE=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
