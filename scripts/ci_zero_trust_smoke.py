"""Real loopback Zero Trust lifecycle smoke on a disposable synthetic database."""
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
from app.identity_mfa import create_master_file,load_master,totp_at,STEP
from app.identity_zero_trust import ZeroTrustStore,initialize_zero_trust
from scripts.ci_identity_smoke import request


def main():
    root=Path(__file__).resolve().parents[1]
    prefix="/api/v3/seguranca"
    with TemporaryDirectory(prefix="qualityrpa-zt-") as tmp:
        db=Path(tmp)/"zt.sqlite"
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
        env.update(QUALITYRPA_IDENTITY_MODE="zero_trust_pilot",QUALITYRPA_IDENTITY_PATH=str(db),
                   QUALITYRPA_MFA_KEY_FILE=str(Path(tmp)/"zt.key"),
                   QUALITYRPA_ALLOWED_HOSTS="127.0.0.1,localhost",
                   QUALITYRPA_INVENTORY_PATH=str(Path(tmp)/"forbidden.sqlite"))
        create_master_file(env)
        master=load_master(env)
        initialize_zero_trust(db,master)
        store=ZeroTrustStore(db,master)
        for tenant in ("DEMO-A","DEMO-B"):
            store.register_tenant(tenant)
        password=secrets.token_urlsafe(32)
        identities=[]
        for tenant,user,role in (("DEMO-A","DEMO-ANALISTA","analista"),("DEMO-A","DEMO-GESTOR","gestor"),
                                 ("DEMO-B","DEMO-LEITOR","leitor")):
            e=store.provision(tenant,user,role,password,("estoque",))
            seed=base64.b32decode(e.manual_seed)
            at=int(time.time())
            ZeroTrustStore(db,master,clock=lambda:at).activate(tenant,user,password,totp_at(seed,at//STEP-1))
            identities.append((tenant,user,seed))
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        base=f"http://127.0.0.1:{port}"
        proc=subprocess.Popen([sys.executable,"-m","uvicorn","app.main:app","--host","127.0.0.1",
                              "--port",str(port),"--no-proxy-headers","--no-access-log"],
                              cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if proc.poll() is not None: raise RuntimeError("Zero Trust runtime exited before startup")
                try:
                    if request(base,"/health")[0]==200: break
                except (URLError,OSError): pass
                time.sleep(.25)
            else: raise RuntimeError("Zero Trust runtime startup timeout")
            def call(endpoint,token=None,payload=None):
                return request(base,prefix+endpoint,"POST" if payload is not None else "GET",payload,token)
            tokens=[]
            for tenant,user,seed in identities:
                status,raw=call("/login",payload={"empresa_demo":tenant,"usuario_demo":user,"senha":password,
                    "codigo_totp":totp_at(seed,int(time.time())//STEP)})
                assert status==200
                tokens.append(json.loads(raw)["access_token"])
            a,m,o=tokens
            status,raw=call("/modulos",a)
            assert status==200 and [v["modulo"] for v in json.loads(raw)["modulos"]]==["estoque"]
            status,raw=call("/registros/criar",a,{"modulo":"estoque"})
            assert status==200 and json.loads(raw)["execucao_operacional"] is False
            item={"modulo":"estoque","registro":json.loads(raw)["id"]}
            assert call("/registros/enviar",a,item)[0]==200
            assert call("/registros/revisar",a,{**item,"decisao":"validado_demo"})[0]==403
            assert call("/registros/revisar",m,{**item,"decisao":"validado_demo"})[0]==200
            status,raw=call("/registros/consultar",o,{"modulo":"estoque"})
            assert status==200 and json.loads(raw)["registros"]==[]
            assert call("/registros/criar",o,{"modulo":"estoque"})[0]==403
            assert call("/registros/consultar",a,{"modulo":"compras"})[0]==403
            assert request(base,"/api/v3/estoque/materiais",token=a)[0]==404
            store.transition_tenant("DEMO-A","suspended")
            assert call("/modulos",a)[0]==401
            assert call("/perfil",m)[0]==401
            assert call("/registros/criar",a,{"modulo":"estoque"})[0]==401
            assert call("/perfil",o)[0]==200
            tenant,user,seed=identities[0]
            payload={"empresa_demo":tenant,"usuario_demo":user,"senha":password,
                     "codigo_totp":totp_at(seed,int(time.time())//STEP+1)}
            assert call("/login",payload=payload)[0]==401
            store.transition_tenant("DEMO-A","active")
            assert call("/perfil",a)[0]==401
            status,raw=call("/login",payload=payload)
            assert status==200
            fresh=json.loads(raw)["access_token"]
            status,raw=call("/perfil",fresh)
            assert status==200 and json.loads(raw)["tenant_generation"]==3
            assert json.loads(raw)["tenant_verified"] is True
            store.transition_tenant("DEMO-A","retired")
            assert call("/perfil",fresh)[0]==401
            assert call("/perfil",o)[0]==200
            assert not Path(env["QUALITYRPA_INVENTORY_PATH"]).exists()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill();proc.wait(timeout=10)
    print("ZT_REAL_LOOPBACK=PASS")
    print("ZT_EXPLICIT_MODULE_SCOPE=PASS")
    print("ZT_SEPARATION_OF_DUTIES=PASS")
    print("ZT_CROSS_TENANT_DENIAL=PASS")
    print("ZT_SUSPEND_RESUME_RETIRE_REVOCATION=PASS")
    print("ZT_LEGACY_BUSINESS_BOUNDARY=PASS")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    main()
