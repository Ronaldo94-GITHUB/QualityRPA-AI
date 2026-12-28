"""Real loopback identity pilot smoke; synthetic disposable database only."""
import json
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request,urlopen

sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from app.identity import IdentityStore,initialize


def request(base,path,method="GET",payload=None,token=None,legacy_key=None):
    headers={}
    if token:
        headers["Authorization"]="Bearer "+token
    if legacy_key:
        headers["X-API-Key"]=legacy_key
    data=None
    if payload is not None:
        data=json.dumps(payload).encode()
        headers["Content-Type"]="application/json"
    req=Request(base+path,data=data,headers=headers,method=method)
    try:
        with urlopen(req,timeout=8) as response:
            return response.status,response.read()
    except HTTPError as exc:
        with exc:
            return exc.code,exc.read()


def main():
    root=Path(__file__).resolve().parents[1]
    prefix="/api/v3/seguranca"
    with TemporaryDirectory(prefix="qualityrpa-identity-") as tmp:
        path=Path(tmp)/"identity.sqlite"
        initialize(path)
        store=IdentityStore(path)
        password=secrets.token_urlsafe(32)
        codes_a=store.provision("DEMO-A","DEMO-ADMIN","administrador",password)
        codes_b=store.provision("DEMO-B","DEMO-WORKER","colaborador",password)
        old_key=secrets.token_urlsafe(32)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1",0))
            port=sock.getsockname()[1]
        base=f"http://127.0.0.1:{port}"
        env={k:v for k,v in os.environ.items() if not k.upper().startswith("QUALITYRPA_")}
        env.update(QUALITYRPA_IDENTITY_MODE="pilot",QUALITYRPA_IDENTITY_PATH=str(path),
                   QUALITYRPA_INTEGRATION_KEY=old_key,QUALITYRPA_ALLOWED_HOSTS="127.0.0.1,localhost",
                   QUALITYRPA_INVENTORY_PATH=str(Path(tmp)/"must-not-create.sqlite"))
        proc=subprocess.Popen([sys.executable,"-m","uvicorn","app.main:app","--host","127.0.0.1",
                               "--port",str(port),"--no-proxy-headers","--no-access-log"],
                              cwd=root,env=env,stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL)
        try:
            deadline=time.monotonic()+30
            while time.monotonic()<deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Identity runtime exited before startup")
                try:
                    if request(base,"/health")[0]==200:
                        break
                except (URLError,OSError):
                    pass
                time.sleep(.25)
            else:
                raise RuntimeError("Identity runtime startup timed out")
            assert request(base,"/seguranca")[0]==200
            assert request(base,prefix+"/perfil")[0]==401
            def authenticate(tenant,user,code):
                return request(base,prefix+"/login","POST",{"empresa_demo":tenant,"usuario_demo":user,
                                 "senha":password,"codigo_unico":code})
            status,raw=authenticate("DEMO-A","DEMO-ADMIN",codes_a[0])
            assert status==200
            admin=json.loads(raw)["access_token"]
            assert authenticate("DEMO-A","DEMO-ADMIN",codes_a[0])[0]==401
            status,raw=authenticate("DEMO-B","DEMO-WORKER",codes_b[0])
            assert status==200
            worker=json.loads(raw)["access_token"]
            status,raw=request(base,prefix+"/perfil",token=admin)
            assert status==200 and json.loads(raw)["empresa_demo"]=="DEMO-A"
            status,raw=request(base,prefix+"/usuarios",token=admin)
            assert status==200 and "DEMO-WORKER" not in raw.decode()
            assert request(base,prefix+"/usuarios",token=worker)[0]==403
            for uri in ("/central","/api/v3/gestao/resumo","/api/v3/estoque/materiais","/processar"):
                assert request(base,uri,token=admin)[0]==404
                assert request(base,uri,legacy_key=old_key)[0]==404
            assert request(base,prefix+"/revogar-sessoes","POST",token=admin)[0]==200
            assert request(base,prefix+"/perfil",token=admin)[0]==401
            assert request(base,prefix+"/perfil",token=worker)[0]==200
            assert request(base,prefix+"/logout","POST",token=worker)[0]==200
            assert request(base,prefix+"/perfil",token=worker)[0]==401
            assert not Path(env["QUALITYRPA_INVENTORY_PATH"]).exists()
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print("IDENTITY_LOOPBACK_RUNTIME=PASS")
    print("IDENTITY_CODE_REPLAY_DENIAL=PASS")
    print("IDENTITY_TENANT_DIRECTORY_ISOLATION=PASS")
    print("IDENTITY_LEGACY_BOUNDARY=PASS")
    print("IDENTITY_SESSION_REVOCATION=PASS")
    print("BUSINESS_DATA_SCOPE=BLOCKED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    main()
