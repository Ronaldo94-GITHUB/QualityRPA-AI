"""Real browser acceptance of the synthetic Zero Trust identity pilot only."""
import base64
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import URLError
from app.identity_mfa import create_master_file, load_master, totp_at, STEP
from app.identity_zero_trust import ZeroTrustStore, initialize_zero_trust
from scripts.ci_identity_smoke import request


def main():
    configured = os.environ.get("CHROMIUM_EXECUTABLE")
    browser = Path(configured) if configured else None
    if not browser or not browser.is_absolute() or not browser.is_file() or not os.access(browser, os.X_OK):
        raise RuntimeError("BROWSER_EXECUTABLE_UNAVAILABLE")
    root = Path(__file__).resolve().parents[1]
    with TemporaryDirectory(prefix="qualityrpa-b19g-") as tmp:
        lab = Path(tmp)
        db = lab / "identity.sqlite"
        env = {k: v for k, v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
        env.update(QUALITYRPA_IDENTITY_MODE="zero_trust_pilot",
                   QUALITYRPA_IDENTITY_PATH=str(db),
                   QUALITYRPA_MFA_KEY_FILE=str(lab / "mfa.key"),
                   QUALITYRPA_ALLOWED_HOSTS="127.0.0.1,localhost",
                   QUALITYRPA_INVENTORY_PATH=str(lab / "forbidden.sqlite"))
        create_master_file(env)
        master = load_master(env)
        initialize_zero_trust(db, master)
        store = ZeroTrustStore(db, master)
        for tenant in ("DEMO-A", "DEMO-B"):
            store.register_tenant(tenant)
        users = []
        for tenant, user, role in (("DEMO-A", "DEMO-ANALISTA", "analista"),
                                   ("DEMO-A", "DEMO-GESTOR", "gestor"),
                                   ("DEMO-B", "DEMO-LEITOR", "leitor")):
            password = secrets.token_urlsafe(32)
            enrolment = store.provision(tenant, user, role, password, ("estoque",))
            seed = base64.b32decode(enrolment.manual_seed)
            at = int(time.time())
            ZeroTrustStore(db, master, clock=lambda: at).activate(tenant, user, password, totp_at(seed, at // STEP - 1))
            users.append({"tenant": tenant, "user": user, "password": password, "seed": seed.hex()})
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen([sys.executable, "-m", "uvicorn", "app.main:app",
                                 "--host", "127.0.0.1", "--port", str(port),
                                 "--no-proxy-headers", "--no-access-log"],
                                cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("IDENTITY_RUNTIME_EXITED")
                try:
                    if request(base, "/health")[0] == 200:
                        break
                except (URLError, OSError):
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError("IDENTITY_RUNTIME_TIMEOUT")
            # Only generated lab credentials via stdin, never command line or logs.
            script = Path(__file__).with_suffix(".js")
            subprocess.run(["node", str(script), str(browser)],
                           input=json.dumps({"base": base, "identities": users}),
                           text=True, timeout=180, check=True)
            assert not (lab / "forbidden.sqlite").exists()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print("B19G_IDENTITY_RUNTIME_CLEANUP=PASS")
    print("BUSINESS_DATA_SCOPE=BLOCKED")
    print("STAGING_DEPLOYMENT=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
