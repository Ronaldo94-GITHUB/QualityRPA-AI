import os
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.identity import initialize, IdentityStore
from app.security_boundary import PILOT_ROUTES


class IdentityHTTPTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"identity.sqlite"
        initialize(self.path)
        self.password="Synthetic-HTTP-Passphrase-42"
        self.codes=IdentityStore(self.path).provision("DEMO-A","DEMO-ADMIN","administrador",self.password)
        self.worker=IdentityStore(self.path).provision("DEMO-B","DEMO-WORKER","colaborador",self.password)
        env=patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"pilot","QUALITYRPA_IDENTITY_PATH":str(self.path),
                                  "QUALITYRPA_INTEGRATION_KEY":"synthetic-"+"k"*40})
        env.start();self.addCleanup(env.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1",client=("127.0.0.1",50000))
        self.addCleanup(self.client.close)
        self.root="/api/v3/seguranca"

    def login(self,tenant="DEMO-A",user="DEMO-ADMIN",codes=None):
        data={"empresa_demo":tenant,"usuario_demo":user,"senha":self.password,
              "codigo_unico":(codes or self.codes)[0]}
        r=self.client.post(self.root+"/login",json=data)
        self.assertEqual(r.status_code,200,r.text)
        self.assertEqual(r.headers["cache-control"],"no-store")
        return {"Authorization":"Bearer "+r.json()["access_token"]}

    def test_profile_directory_audit_and_revoke(self):
        admin=self.login()
        worker=self.login("DEMO-B","DEMO-WORKER",self.worker)
        result=self.client.get(self.root+"/perfil",headers=admin)
        self.assertEqual(result.json()["empresa_demo"],"DEMO-A")
        self.assertFalse(result.json()["acesso_dados_operacionais"])
        self.assertEqual(self.client.get(self.root+"/usuarios",headers=admin).json()["usuarios"],
                         [{"usuario_demo":"DEMO-ADMIN","perfil":"administrador","ativo":True}])
        self.assertEqual(self.client.get(self.root+"/usuarios",headers=worker).status_code,403)
        self.assertEqual(self.client.get(self.root+"/auditoria",headers=worker).status_code,403)
        self.assertNotIn("DEMO-WORKER",self.client.get(self.root+"/auditoria",headers=admin).text)
        self.assertEqual(self.client.post(self.root+"/revogar-sessoes",headers=admin).status_code,200)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=admin).status_code,401)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=worker).status_code,200)
        self.assertEqual(self.client.post(self.root+"/logout",headers=worker).status_code,200)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=worker).status_code,401)

    def test_deny_by_default_even_with_legacy_key_or_pilot_token(self):
        headers=self.login()
        legacy={"X-API-Key":os.environ["QUALITYRPA_INTEGRATION_KEY"]}
        for path in ("/dashboard","/central","/docs","/openapi.json","/api/v3/gestao/resumo",
                     "/api/v2/historico","/api/v3/estoque/materiais","/processar","/api/v3/seguranca/nao-revisado"):
            with self.subTest(path=path):
                self.assertEqual(self.client.get(path,headers=headers).status_code,404)
                self.assertEqual(self.client.post(path,headers=legacy,json={}).status_code,404)
        for route in app.routes:
            path=getattr(route,"path",None)
            if path and path not in PILOT_ROUTES and "{" not in path:
                self.assertEqual(self.client.get(path).status_code,404,path)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=legacy).status_code,400)
        self.assertEqual(self.client.get(self.root+"/perfil").status_code,401)
        self.assertEqual(self.client.get(self.root+"/perfil?empresa_demo=DEMO-B",headers=headers).status_code,400)

    def test_closed_on_bad_mode_bad_forwarding_and_duplicate_headers(self):
        for name in ("Forwarded","X-Forwarded-For","X-Forwarded-Host","X-Forwarded-Proto"):
            self.assertEqual(self.client.get("/seguranca",headers={name:"127.0.0.1"}).status_code,403)
        self.assertEqual(self.client.get("/seguranca",headers={"Origin":"https://example.test"}).status_code,403)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=[("Authorization","Bearer one"),("Authorization","Bearer two")]).status_code,400)
        with TestClient(app,base_url="http://127.0.0.1",client=("192.0.2.10",50000)) as remote:
            self.assertEqual(remote.get("/seguranca").status_code,403)
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"misconfigured"}):
            self.assertEqual(self.client.get("/health").status_code,503)
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"legacy_demo"}):
            self.assertEqual(self.client.get("/seguranca").status_code,404)
            self.assertEqual(self.client.post(self.root+"/login",json={"empresa_demo":"DEMO-A","usuario_demo":"DEMO-ADMIN","senha":self.password,"codigo_unico":self.codes[0]}).status_code,404)

    def test_payload_bounds_no_secrets_in_validation_and_ui(self):
        page=self.client.get("/seguranca")
        self.assertEqual(page.status_code,200)
        self.assertIn("frame-ancestors 'none'",page.headers["content-security-policy"])
        self.assertNotIn(self.password,page.text)
        self.assertNotRegex(page.text,r"localStorage|sessionStorage|innerHTML")
        r=self.client.post(self.root+"/login",json={"empresa_demo":"DEMO-A","usuario_demo":"DEMO-ADMIN",
                                                   "senha":self.password,"codigo_unico":self.codes[0],"perfil":"administrador"})
        self.assertEqual(r.status_code,422)
        self.assertNotIn(self.password,r.text)
        self.assertNotIn(self.codes[0],r.text)
        self.assertEqual(self.client.post(self.root+"/login",content=b"x"*(16*1024+1)).status_code,413)

    def test_missing_identity_storage_fails_without_creating(self):
        missing=self.path.with_name("missing.sqlite")
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_PATH":str(missing)}):
            r=self.client.post(self.root+"/login",json={"empresa_demo":"DEMO-A","usuario_demo":"DEMO-ADMIN","senha":self.password,"codigo_unico":self.codes[0]})
            self.assertEqual(r.status_code,503)
        self.assertFalse(missing.exists())
