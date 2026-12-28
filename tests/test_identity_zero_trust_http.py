"""Full application boundary for explicit zero-trust pilot mode."""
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
from app.identity_zero_trust import ZeroTrustStore,initialize_zero_trust,configured_zero_trust_store


class ZeroTrustHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.dir=Path(tmp.name)
        self.password=secrets.token_urlsafe(32)
        self.now=1_800_000_000
        env=patch.dict(os.environ,{
            "QUALITYRPA_IDENTITY_MODE":"zero_trust_pilot",
            "QUALITYRPA_IDENTITY_PATH":str(self.dir/"zt.sqlite"),
            "QUALITYRPA_MFA_KEY_FILE":str(self.dir/"zt.key"),
            "QUALITYRPA_INVENTORY_PATH":str(self.dir/"forbidden.sqlite")})
        env.start();self.addCleanup(env.stop)
        create_master_file()
        self.master=load_master()
        initialize_zero_trust(self.dir/"zt.sqlite",self.master)
        self.store=ZeroTrustStore(self.dir/"zt.sqlite",self.master,clock=lambda:self.now)
        def real_store():
            result=configured_zero_trust_store()
            result.clock=lambda:self.now
            return result
        mocked=patch("app.identity_http.configured_zero_trust_store",side_effect=real_store)
        mocked.start();self.addCleanup(mocked.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1",client=("127.0.0.1",50000))
        self.addCleanup(self.client.close)
        self.root="/api/v3/seguranca"
        for tenant in ("DEMO-A","DEMO-B"):
            self.store.register_tenant(tenant)

    def login(self,tenant,seed):
        self.now+=STEP
        return self.client.post(self.root+"/login",json={"empresa_demo":tenant,"usuario_demo":"DEMO-USER",
            "senha":self.password,"codigo_totp":totp_at(seed,self.now//STEP)})

    def account(self,tenant):
        e=self.store.provision(tenant,"DEMO-USER","analista",self.password,("estoque",))
        seed=base64.b32decode(e.manual_seed)
        self.store.activate(tenant,"DEMO-USER",self.password,totp_at(seed,self.now//STEP))
        result=self.login(tenant,seed)
        self.assertEqual(result.status_code,200)
        return {"Authorization":"Bearer "+result.json()["access_token"]},seed

    def test_suspend_resume_and_tenant_scope_real_routes(self):
        a,seed=self.account("DEMO-A")
        b,_=self.account("DEMO-B")
        result=self.client.post(self.root+"/registros/criar",headers=a,json={"modulo":"estoque"})
        self.assertEqual(result.status_code,200)
        self.store.transition_tenant("DEMO-A","suspended")
        for endpoint in ("/perfil","/modulos"):
            self.assertEqual(self.client.get(self.root+endpoint,headers=a).status_code,401)
        for endpoint in ("/registros/consultar","/registros/criar"):
            self.assertEqual(self.client.post(self.root+endpoint,headers=a,json={"modulo":"estoque"}).status_code,401)
        self.assertEqual(self.login("DEMO-A",seed).status_code,401)
        self.assertEqual(self.client.post(self.root+"/registros/consultar",headers=b,json={"modulo":"estoque"}).json()["registros"],[])
        self.store.transition_tenant("DEMO-A","active")
        self.assertEqual(self.client.get(self.root+"/perfil",headers=a).status_code,401)
        fresh=self.login("DEMO-A",seed)
        self.assertEqual(fresh.status_code,200)
        auth={"Authorization":"Bearer "+fresh.json()["access_token"]}
        p=self.client.get(self.root+"/perfil",headers=auth)
        self.assertEqual(p.json()["tenant_generation"],3)
        self.assertTrue(p.json()["tenant_verified"])
        self.assertFalse(p.json()["acesso_dados_operacionais"])
        self.assertEqual(p.headers["cache-control"],"no-store")
        self.assertEqual(self.client.post(self.root+"/registros/consultar",headers=auth,json={"modulo":"estoque"}).json()["registros"][0]["id"],result.json()["id"])

    def test_no_client_controlled_context_or_legacy_downgrade(self):
        a,_=self.account("DEMO-A")
        for name,value in (("X-Tenant-ID","DEMO-B"),("X-Tenant","DEMO-B"),("X-Company-ID","DEMO-B"),
                           ("X-User-ID","DEMO-ADMIN"),("X-Role","administrador"),("X-Real-IP","127.0.0.1"),
                           ("X-Authenticated-User","DEMO-ADMIN"),("X-Forwarded-Port","443"),("Cookie","tenant=DEMO-B")):
            with self.subTest(name=name):
                self.assertEqual(self.client.get(self.root+"/perfil",headers={**a,name:value}).status_code,400)
        self.assertEqual(self.client.get(self.root+"/perfil?empresa_demo=DEMO-B",headers=a).status_code,400)
        self.assertEqual(self.client.post(self.root+"/registros/criar",headers=a,json={"modulo":"estoque","empresa_demo":"DEMO-B"}).status_code,422)
        self.assertEqual(self.client.post(self.root+"/tenant/resume",headers=a,json={"empresa_demo":"DEMO-B"}).status_code,404)
        self.assertEqual(self.client.get("/api/v3/estoque/materiais",headers=a).status_code,404)
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"rbac_pilot"}):
            self.assertEqual(self.client.get(self.root+"/perfil",headers=a).status_code,503)
        with TestClient(app,base_url="http://127.0.0.1",client=("192.0.2.10",50000)) as remote:
            self.assertEqual(remote.get(self.root+"/perfil",headers=a).status_code,403)
        self.assertEqual(self.client.get("/seguranca").status_code,200)
        self.assertFalse((self.dir/"forbidden.sqlite").exists())
