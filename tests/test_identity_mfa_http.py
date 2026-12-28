"""MFA HTTP acceptance using the application and actual SQLite key boundary."""
import base64
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient
from app.main import app
from app.identity_mfa import (MFAStore, configured_mfa_store, create_master_file,
    load_master, initialize_mfa, totp_at, STEP)


class MFAHTTPTests(unittest.TestCase):
    def setUp(self):
        directory=TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        root=Path(directory.name)
        self.path=root/"factor.sqlite"
        self.key=root/"factor.key"
        self.now=1_800_000_000
        self.password=secrets.token_urlsafe(32)
        env=patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"mfa_pilot",
            "QUALITYRPA_IDENTITY_PATH":str(self.path),"QUALITYRPA_MFA_KEY_FILE":str(self.key),
            "QUALITYRPA_INVENTORY_PATH":str(root/"forbidden.sqlite")})
        env.start();self.addCleanup(env.stop)
        create_master_file()
        self.master=load_master()
        initialize_mfa(self.path,self.master)
        self.store=MFAStore(self.path,self.master,clock=lambda:self.now)
        self.enrolment=self.store.provision("DEMO-A","DEMO-USER","administrador",self.password)
        def real_store_with_clock():
            store=configured_mfa_store()
            store.clock=lambda:self.now
            return store
        mocked=patch("app.identity_http.configured_mfa_store",side_effect=real_store_with_clock)
        mocked.start();self.addCleanup(mocked.stop)
        self.client=TestClient(app,base_url="http://127.0.0.1",client=("127.0.0.1",50000))
        self.addCleanup(self.client.close)
        self.root="/api/v3/seguranca"

    def code(self):
        return totp_at(base64.b32decode(self.enrolment.manual_seed),self.now//STEP)

    def payload(self):
        return {"empresa_demo":"DEMO-A","usuario_demo":"DEMO-USER",
                "senha":self.password,"codigo_totp":self.code()}

    def activate(self):
        self.store.activate("DEMO-A","DEMO-USER",self.password,self.code())
        self.now+=STEP

    def login(self):
        r=self.client.post(self.root+"/login",json=self.payload())
        self.assertEqual(r.status_code,200)
        self.assertTrue(r.json()["mfa_verified"])
        self.assertEqual(r.headers["cache-control"],"no-store")
        return {"Authorization":"Bearer "+r.json()["access_token"]}

    def test_mfa_http_and_replay(self):
        pending=self.client.post(self.root+"/login",json=self.payload())
        self.assertEqual(pending.status_code,401)
        self.activate()
        auth=self.login()
        profile=self.client.get(self.root+"/perfil",headers=auth)
        self.assertTrue(profile.json()["mfa_verified"])
        self.assertFalse(profile.json()["acesso_dados_operacionais"])
        self.assertEqual(self.client.post(self.root+"/login",json=self.payload()).status_code,401)
        self.assertEqual(self.client.post(self.root+"/logout",headers=auth).status_code,200)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=auth).status_code,401)

    def test_deny_legacy_and_recovery_login_never_expose_seed(self):
        self.activate()
        data=self.payload()
        data["codigo_unico"]=self.enrolment.recovery_codes[0]
        self.assertEqual(self.client.post(self.root+"/login",json=data).status_code,401)
        data.pop("codigo_totp")
        self.assertEqual(self.client.post(self.root+"/login",json=data).status_code,401)
        data.pop("codigo_unico")
        self.assertEqual(self.client.post(self.root+"/login",json=data).status_code,401)
        page=self.client.get("/seguranca")
        self.assertEqual(page.status_code,200)
        self.assertIn('data-factor="codigo_totp"',page.text)
        self.assertIn('maxlength="6"',page.text)
        self.assertNotIn(self.enrolment.manual_seed,page.text)
        data=self.payload()
        data["codigo_totp"]=self.enrolment.manual_seed
        response=self.client.post(self.root+"/login",json=data)
        self.assertEqual(response.status_code,422)
        self.assertNotIn(self.enrolment.manual_seed,response.text)
        self.assertNotIn(self.password,response.text)
        auth=self.login()
        for path in ("/central","/docs","/api/v3/estoque/materiais","/api/v2/historico"):
            self.assertEqual(self.client.get(path,headers=auth).status_code,404)
        self.assertFalse(Path(os.environ["QUALITYRPA_INVENTORY_PATH"]).exists())

    def test_wrong_key_and_downgrade_fail_closed(self):
        self.activate()
        auth=self.login()
        original=self.key.read_bytes()
        self.key.write_bytes(secrets.token_bytes(32))
        self.assertEqual(self.client.get(self.root+"/perfil",headers=auth).status_code,503)
        self.key.write_bytes(original)
        with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":"pilot"}):
            self.assertEqual(self.client.get(self.root+"/perfil",headers=auth).status_code,503)
            body=self.payload()
            body["codigo_unico"]=self.enrolment.recovery_codes[0]
            body.pop("codigo_totp")
            self.assertEqual(self.client.post(self.root+"/login",json=body).status_code,503)
        self.assertEqual(self.client.get(self.root+"/perfil",headers=auth).status_code,200)

    def test_remote_and_forwarded_rejected(self):
        with TestClient(app,base_url="http://127.0.0.1",client=("192.0.2.10",50000)) as remote:
            self.assertEqual(remote.get("/seguranca").status_code,403)
        self.assertEqual(self.client.get("/seguranca",headers={"Forwarded":"for=127.0.0.1"}).status_code,403)
        self.assertEqual(self.client.get("/seguranca",headers={"Origin":"https://example.test"}).status_code,403)
        self.assertEqual(self.client.get("/seguranca",headers={"X-API-Key":"legacy"}).status_code,400)
