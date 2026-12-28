"""Real loopback RBAC smoke. Every operation is isolated and synthetic."""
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
from app.identity_rbac import RBACStore,initialize_rbac
from scripts.ci_identity_smoke import request


def main():
    root=Path(__file__).resolve().parents[1]
    prefix="/api/v3/seguranca"
    with TemporaryDirectory(prefix="qualityrpa-rbac-") as tmp:
        db=Path(tmp)/"rbac.sqlite"
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
        env.update(QUALITYRPA_IDENTITY_MODE="rbac_pilot",QUALITYRPA_IDENTITY_PATH=str(db),
                   QUALITYRPA_MFA_KEY_FILE=str(Path(tmp)/"rbac.key"),
                   QUALITYRPA_ALLOWED_HOSTS="127.0.0.1,localhost",
                   QUALITYRPA_INVENTORY_PATH=str(Path(tmp)/"forbidden.sqlite"))
        create_master_file(env)
        master=load_master(env)
        initialize_rbac(db,master)
        store=RBACStore(db,master)
        password=secrets.token_urlsafe(32)
        identities=[]
        for tenant,user,role in (("DEMO-A","DEMO-ANALISTA","analista"),("DEMO-A","DEMO-GESTOR","gestor"),
                                 ("DEMO-B","DEMO-LEITOR","leitor")):
            e=store.provision(tenant,user,role,password,("estoque",))
            seed=base64.b32decode(e.manual_seed)
            at=int(time.time())
            RBACStore(db,master,clock=lambda:at).activate(tenant,user,password,totp_at(seed,at//STEP-1))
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
                if proc.poll() is not None: raise RuntimeError("RBAC runtime exited before startup")
                try:
                    if request(base,"/health")[0]==200: break
                except (URLError,OSError): pass
                time.sleep(.25)
            else: raise RuntimeError("RBAC runtime startup timeout")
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
            store.set_scope("DEMO-A","DEMO-ANALISTA","leitor",())
            assert call("/modulos",a)[0]==401
            assert not Path(env["QUALITYRPA_INVENTORY_PATH"]).exists()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try: proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill();proc.wait(timeout=10)
    print("RBAC_REAL_LOOPBACK=PASS")
    print("RBAC_EXPLICIT_MODULE_SCOPE=PASS")
    print("RBAC_SEPARATION_OF_DUTIES=PASS")
    print("RBAC_SYNTHETIC_CROSS_TENANT_DENIAL=PASS")
    print("RBAC_SCOPE_CHANGE_REVOCATION=PASS")
    print("RBAC_LEGACY_BUSINESS_BOUNDARY=PASS")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    main()
