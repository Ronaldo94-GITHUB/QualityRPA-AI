"""Full application HTTP RBAC, legacy deny boundary, and role tampering."""
import base64
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.identity_mfa import create_master_file,load_master,totp_at,STEP
from app.identity_rbac import RBACStore,initialize_rbac,configured_rbac_store
from app.rbac_policy import LEGACY_ROUTES
from app.security_boundary import RBAC_ROUTES


class RBACHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        self.password=secrets.token_urlsafe(32)
        self.now=1_800_000_000
        self.env={"QUALITYRPA_IDENTITY_MODE":"rbac_pilot",
                  "QUALITYRPA_IDENTITY_PATH":str(self.dir/"rbac.sqlite"),
                  "QUALITYRPA_MFA_KEY_FILE":str(self.dir/"rbac.key"),
                  "QUALITYRPA_INVENTORY_PATH":str(self.dir/"forbidden.sqlite")}
        env=patch.dict(os.environ,self.env)
        env.start();self.addCleanup(env.stop)
        create_master_file()
        self.master=load_master()
        initialize_rbac(self.env["QUALITYRPA_IDENTITY_PATH"],self.master)
        self.store=RBACStore(self.env["QUALITYRPA_IDENTITY_PATH"],self.master,clock=lambda:self.now)
        def real_store():
            result=configured_rbac_store()
            result.clock=lambda:self.now
            return result
        mock=patch("app.identity_http.configured_rbac_store",side_effect=real_store)
        mock.start();self.addCleanup(mock.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1",client=("127.0.0.1",50000))
        self.addCleanup(self.client.close)
        self.root="/api/v3/seguranca"

    def account(self,role,tenant="DEMO-A",user=None,modules=("estoque",)):
        user=user or "DEMO-"+role.upper()
        e=self.store.provision(tenant,user,role,self.password,modules)
        seed=base64.b32decode(e.manual_seed)
        self.store.activate(tenant,user,self.password,totp_at(seed,self.now//STEP))
        self.now+=STEP
        r=self.client.post(self.root+"/login",json={"empresa_demo":tenant,"usuario_demo":user,
                     "senha":self.password,"codigo_totp":totp_at(seed,self.now//STEP)})
        self.assertEqual(r.status_code,200)
        return {"Authorization":"Bearer "+r.json()["access_token"]}

    def post(self,endpoint,auth,data):
        return self.client.post(self.root+endpoint,headers=auth,json=data)

    def test_synthetic_http_workflow_and_tenant_isolation(self):
        a=self.account("analista")
        m=self.account("gestor")
        o=self.account("leitor",tenant="DEMO-OTHER")
        p=self.client.get(self.root+"/perfil",headers=a)
        self.assertTrue(p.json()["rbac_verified"])
        self.assertFalse(p.json()["acesso_dados_operacionais"])
        catalog=self.client.get(self.root+"/modulos",headers=a)
        self.assertEqual(catalog.json()["modulos"][0]["modulo"],"estoque")
        self.assertEqual(catalog.headers["cache-control"],"no-store")
        created=self.post("/registros/criar",a,{"modulo":"estoque"})
        self.assertEqual(created.status_code,200)
        item=created.json()
        body={"modulo":"estoque","registro":item["id"]}
        self.assertFalse(item["execucao_operacional"])
        self.assertEqual(self.post("/registros/enviar",a,body).status_code,200)
        self.assertEqual(self.post("/registros/revisar",a,{**body,"decisao":"validado_demo"}).status_code,403)
        self.assertEqual(self.post("/registros/revisar",m,{**body,"decisao":"validado_demo"}).json()["status"],"validado_demo")
        self.assertEqual(self.post("/registros/consultar",o,{"modulo":"estoque"}).json()["registros"],[])
        self.assertEqual(self.post("/registros/consultar",a,{"modulo":"compras"}).status_code,403)
        self.assertFalse((self.dir/"forbidden.sqlite").exists())

    def test_denied_missing_bearer_payload_escalation_and_scope_revocation(self):
        auth=self.account("leitor")
        self.assertEqual(self.client.get(self.root+"/modulos").status_code,401)
        self.assertEqual(self.post("/registros/criar",auth,{"modulo":"estoque"}).status_code,403)
        for field,value in (("perfil","administrador"),("empresa_demo","DEMO-OTHER"),
                            ("usuario_demo","DEMO-ADMIN"),("execucao_operacional",True)):
            with self.subTest(field=field):
                self.assertEqual(self.post("/registros/consultar",auth,{"modulo":"estoque",field:value}).status_code,422)
        self.assertEqual(self.post("/registros/consultar",auth,{"modulo":"*"}).status_code,422)
        self.assertEqual(self.client.get(self.root+"/modulos?empresa_demo=DEMO-OTHER",headers=auth).status_code,400)
        self.store.set_scope("DEMO-A","DEMO-LEITOR","leitor",())
        self.assertEqual(self.client.get(self.root+"/modulos",headers=auth).status_code,401)

    def test_every_legacy_route_denied_even_to_authenticated_admin(self):
        auth=self.account("administrador",modules=("estoque","compras","dashboard"))
        for method,path in LEGACY_ROUTES:
            resolved=path.replace("{identifier}","a"*32)
            with self.subTest(method=method,path=resolved):
                self.assertEqual(self.client.request(method,resolved,headers=auth).status_code,404)
                self.assertEqual(self.client.request(method,resolved,headers={"X-API-Key":"legacy"}).status_code,404)
        for route in app.routes:
            path=getattr(route,"path",None)
            for method in getattr(route,"methods",None) or ():
                if path and path not in RBAC_ROUTES and path not in {"/central","/docs","/docs/oauth2-redirect","/redoc","/openapi.json"}:
                    self.assertIn((method,path),LEGACY_ROUTES)
        for path in ("/central","/docs","/redoc","/openapi.json","/api/v3/seguranca/conceder"):
            self.assertEqual(self.client.get(path,headers=auth).status_code,404)
        self.assertFalse((self.dir/"forbidden.sqlite").exists())

    def test_old_modes_and_remote_boundary(self):
        auth=self.account("analista")
        for mode in ("pilot","mfa_pilot","legacy_demo"):
            with self.subTest(mode=mode),patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":mode}):
                self.assertEqual(self.client.get(self.root+"/modulos",headers=auth).status_code,404)
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"mfa_pilot"}):
            self.assertEqual(self.client.get(self.root+"/perfil",headers=auth).status_code,503)
        with TestClient(app,base_url="http://127.0.0.1",client=("192.0.2.10",50000)) as remote:
            self.assertEqual(remote.get(self.root+"/modulos",headers=auth).status_code,403)
        page=self.client.get("/seguranca")
        self.assertIn('id="rbac-panel" hidden',page.text)
        self.assertNotIn(self.password,page.text)
        for header,value in (("Forwarded","for=127.0.0.1"),("Origin","https://example.test")):
            self.assertEqual(self.client.get(self.root+"/modulos",headers={**auth,header:value}).status_code,403)
