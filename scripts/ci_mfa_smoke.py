"""Actual Uvicorn loopback MFA; one fresh disposable identity schema and key."""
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

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.identity_mfa import create_master_file,load_master,initialize_mfa,MFAStore,totp_at,STEP
from scripts.ci_identity_smoke import request


def main():
    root=Path(__file__).resolve().parents[1]
    prefix="/api/v3/seguranca"
    with TemporaryDirectory(prefix="qualityrpa-mfa-") as tmp:
        path=Path(tmp)/"mfa.sqlite"
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
        env.update(QUALITYRPA_IDENTITY_MODE="mfa_pilot",QUALITYRPA_IDENTITY_PATH=str(path),
                   QUALITYRPA_MFA_KEY_FILE=str(Path(tmp)/"mfa.key"),
                   QUALITYRPA_ALLOWED_HOSTS="127.0.0.1,localhost",
                   QUALITYRPA_INVENTORY_PATH=str(Path(tmp)/"forbidden.sqlite"))
        create_master_file(env)
        master=load_master(env)
        initialize_mfa(path,master)
        store=MFAStore(path,master)
        password=secrets.token_urlsafe(32)
        enrolment=store.provision("DEMO-A","DEMO-ADMIN","administrador",password)
        seed=base64.b32decode(enrolment.manual_seed)
        # Fix the offline enrolment instant to avoid a wall-clock boundary race.
        # HTTP authentication below uses the real server clock, not this clock.
        enrolled_at=int(time.time())
        enrolment_store=MFAStore(path,master,clock=lambda:enrolled_at)
        enrolment_store.activate("DEMO-A","DEMO-ADMIN",password,totp_at(seed,enrolled_at//STEP-1))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        base=f"http://127.0.0.1:{port}"
        proc=subprocess.Popen([sys.executable,"-m","uvicorn","app.main:app","--host","127.0.0.1",
                "--port",str(port),"--no-proxy-headers","--no-access-log"],cwd=root,env=env,
                stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if proc.poll() is not None:
                    raise RuntimeError("MFA runtime exited before startup")
                try:
                    if request(base,"/health")[0]==200:
                        break
                except (URLError,OSError):
                    pass
                time.sleep(.25)
            else:
                raise RuntimeError("MFA runtime startup timeout")
            status,page=request(base,"/seguranca")
            assert status==200 and b'data-factor="codigo_totp"' in page
            assert enrolment.manual_seed.encode() not in page
            payload={"empresa_demo":"DEMO-A","usuario_demo":"DEMO-ADMIN","senha":password,
                     "codigo_totp":totp_at(seed,int(time.time())//STEP)}
            status,raw=request(base,prefix+"/login","POST",payload)
            assert status==200
            data=json.loads(raw)
            assert data["mfa_verified"] is True
            token=data["access_token"]
            assert request(base,prefix+"/login","POST",payload)[0]==401
            status,raw=request(base,prefix+"/perfil",token=token)
            assert status==200 and json.loads(raw)["mfa_verified"] is True
            assert request(base,"/central",token=token)[0]==404
            assert request(base,"/api/v3/estoque/materiais",token=token)[0]==404
            # Recovery is offline, does not create a session, revokes the old bearer.
            renewed=store.recover("DEMO-A","DEMO-ADMIN",password,enrolment.recovery_codes[0])
            assert renewed.manual_seed!=enrolment.manual_seed
            assert request(base,prefix+"/perfil",token=token)[0]==401
            payload["codigo_totp"]=totp_at(base64.b32decode(renewed.manual_seed),int(time.time())//STEP)
            assert request(base,prefix+"/login","POST",payload)[0]==401
            assert not Path(env["QUALITYRPA_INVENTORY_PATH"]).exists()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print("MFA_TOTP_LOOPBACK=PASS")
    print("MFA_REPLAY_DENIAL=PASS")
    print("MFA_RECOVERY_REVOCATION=PASS")
    print("MFA_REENROLMENT_REQUIRED=PASS")
    print("BUSINESS_DATA_SCOPE=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    main()
