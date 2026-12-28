"""Tenant lifecycle, transactional revalidation and isolation of synthetic data."""
import base64
from contextlib import closing
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Denied, Forbidden, Limited, Unavailable, _derive
from app.identity_mfa import STEP, totp_at
from app.identity_rbac import RBACStore, initialize_rbac
from app.identity_zero_trust import ZeroTrustStore, initialize_zero_trust


class ZeroTrustTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"zt.sqlite"
        self.master=secrets.token_bytes(32)
        self.password=secrets.token_urlsafe(32)
        self.now=1_800_000_000
        initialize_zero_trust(self.path,self.master)
        self.store=self.reopen()
        for tenant in ("DEMO-A","DEMO-B"):
            self.store.register_tenant(tenant)

    def reopen(self):
        return ZeroTrustStore(self.path,self.master,clock=lambda:self.now)

    def code(self,e):
        return totp_at(base64.b32decode(e.manual_seed),self.now//STEP)

    def account(self,tenant="DEMO-A",user="DEMO-USER",role="analista"):
        e=self.store.provision(tenant,user,role,self.password,("estoque",))
        self.store.activate(tenant,user,self.password,self.code(e))
        self.now+=STEP
        return self.store.login(tenant,user,self.password,self.code(e)), e

    def login(self,e,tenant="DEMO-A",user="DEMO-USER"):
        self.now+=STEP
        return self.reopen().login(tenant,user,self.password,self.code(e))

    def test_explicit_registry_and_database_constraints(self):
        with self.assertRaises(Denied):
            self.store.provision("DEMO-UNKNOWN","DEMO-USER","leitor",self.password)
        with self.assertRaises(Forbidden):
            self.store.register_tenant("DEMO-A")
        with patch("app.identity_zero_trust.MAX_TENANTS",2),self.assertRaises(Limited):
            self.store.register_tenant("DEMO-C")
        token,_=self.account()
        self.assertEqual(self.store.whoami(token)["tenant_generation"],1)
        for sql in (
            "UPDATE identities SET tenant='DEMO-B' WHERE tenant='DEMO-A'",
            "DELETE FROM tenants WHERE tenant='DEMO-A'",
            "UPDATE tenants SET tenant='DEMO-C' WHERE tenant='DEMO-A'",
            "INSERT INTO identities SELECT 'DEMO-Z',username,role,salt,password_hash,generation,active FROM identities",
        ):
            with self.subTest(sql=sql),self.assertRaises(sqlite3.IntegrityError):
                with closing(sqlite3.connect(self.path)) as db,db:
                    db.execute(sql)

    def test_suspension_revokes_every_session_without_affecting_other_tenant(self):
        a,e=self.account()
        a2=self.login(e)
        m,_=self.account(user="DEMO-GESTOR",role="gestor")
        b,_=self.account(tenant="DEMO-B")
        record=self.store.create_record(a,"estoque")["id"]
        self.store.transition_tenant("DEMO-A","suspended")
        for token in (a,a2,m):
            for operation in (lambda:self.reopen().whoami(token),
                              lambda:self.reopen().catalogue(token),
                              lambda:self.reopen().list_records(token,"estoque"),
                              lambda:self.reopen().create_record(token,"estoque"),
                              lambda:self.reopen().revoke(token)):
                with self.assertRaises(Denied): operation()
        self.assertEqual(self.reopen().list_records(b,"estoque")["registros"],[])
        self.assertTrue(self.store.whoami(b)["tenant_verified"])
        with self.assertRaises(Denied): self.login(e)
        self.store.transition_tenant("DEMO-A","active")
        with self.assertRaises(Denied): self.store.whoami(a)
        fresh=self.login(e)
        self.assertEqual(self.store.whoami(fresh)["tenant_generation"],3)
        self.assertEqual(self.store.list_records(fresh,"estoque")["registros"][0]["id"],record)

    def test_suspended_tenant_cannot_provision_change_scope_activate_or_recover(self):
        _,e=self.account()
        unconfirmed=self.store.provision("DEMO-A","DEMO-NEW","leitor",self.password)
        self.store.transition_tenant("DEMO-A","suspended")
        with self.assertRaises(Denied):
            self.store.provision("DEMO-A","DEMO-NEXT","leitor",self.password)
        with self.assertRaises(Denied):
            self.store.set_scope("DEMO-A","DEMO-USER","administrador",("estoque",))
        with self.assertRaises(Denied):
            self.store.activate("DEMO-A","DEMO-NEW",self.password,self.code(unconfirmed))
        with self.assertRaises(Denied):
            self.store.recover("DEMO-A","DEMO-USER",self.password,e.recovery_codes[0])
        self.store.transition_tenant("DEMO-A","active")
        # Denied operations did not consume recovery code or promote privileges.
        renewed=self.store.recover("DEMO-A","DEMO-USER",self.password,e.recovery_codes[0])
        self.now+=STEP
        self.store.activate("DEMO-A","DEMO-USER",self.password,self.code(renewed))
        self.now+=600  # Wait out the existing account login quota, never reset it.
        fresh=self.login(renewed)
        self.assertEqual(self.store.whoami(fresh)["perfil"],"analista")

    def test_retirement_terminal_never_reuses_tenant_id(self):
        a,e=self.account()
        b,_=self.account(tenant="DEMO-B")
        record=self.store.create_record(a,"estoque")["id"]
        self.store.transition_tenant("DEMO-A","retired")
        for status in ("active","suspended","retired"):
            with self.assertRaises(Forbidden): self.store.transition_tenant("DEMO-A",status)
        with self.assertRaises(Forbidden): self.store.register_tenant("DEMO-A")
        with self.assertRaises(Denied): self.login(e)
        with self.assertRaises(Denied): self.store.whoami(a)
        with self.assertRaises(Denied):
            self.store.recover("DEMO-A","DEMO-USER",self.password,e.recovery_codes[0])
        self.assertEqual(self.store.list_records(b,"estoque")["registros"],[])
        with self.store._transaction() as db:
            for table in ("sessions","login_codes","mfa_factors","module_grants"):
                self.assertEqual(db.execute(f"SELECT count(*) FROM {table} WHERE tenant=?",("DEMO-A",)).fetchone()[0],0)
            self.assertEqual(db.execute("SELECT record_id FROM synthetic_records WHERE tenant=?",("DEMO-A",)).fetchone()[0],record)

    def test_login_snapshot_invalidated_during_password_verification(self):
        _,e=self.account()
        self.now+=STEP
        def derive(password,salt):
            self.reopen().transition_tenant("DEMO-A","suspended")
            self.reopen().transition_tenant("DEMO-A","active")
            return _derive(password,salt)
        with patch("app.identity._derive",side_effect=derive),self.assertRaises(Denied):
            self.store.login("DEMO-A","DEMO-USER",self.password,self.code(e))
        self.assertTrue(self.store.whoami(self.login(e))["tenant_verified"])

    def test_audit_failure_rolls_back_transition(self):
        a,_=self.account()
        with patch.object(self.store,"_audit",side_effect=Unavailable),self.assertRaises(Unavailable):
            self.store.transition_tenant("DEMO-A","suspended")
        self.assertEqual(self.store.whoami(a)["tenant_generation"],1)
        self.store.transition_tenant("DEMO-A","suspended")
        with self.assertRaises(Denied): self.store.whoami(a)

    def test_cross_tenant_and_same_username_and_module_grants(self):
        a,_=self.account()
        b,_=self.account(tenant="DEMO-B")
        mgr,_=self.account(tenant="DEMO-B",user="DEMO-MGR",role="gestor")
        admin,_=self.account(tenant="DEMO-B",user="DEMO-ADMIN",role="administrador")
        record=self.store.create_record(a,"estoque")["id"]
        with self.assertRaises(Forbidden): self.store.submit_record(b,"estoque",record)
        self.store.submit_record(a,"estoque",record)
        with self.assertRaises(Forbidden): self.store.review_record(mgr,"estoque",record,"validado_demo")
        with self.assertRaises(Forbidden): self.store.list_records(b,"compras")
        self.assertEqual(self.store.list_records(b,"estoque")["registros"],[])
        self.assertFalse(any(record in r["evento"] for r in self.store.module_audit(admin,"estoque")["eventos"]))
        self.store.transition_tenant("DEMO-A","suspended")
        self.assertFalse(any("tenant_suspended" in r["evento"] for r in self.store.list_audit(admin)))

    def test_mfa_and_schema_fail_closed(self):
        a,_=self.account()
        with self.store._transaction() as db:
            db.execute("UPDATE mfa_factors SET confirmed=0 WHERE tenant=?",("DEMO-A",))
        with self.assertRaises(Denied): self.store.whoami(a)
        with self.assertRaises(Unavailable): RBACStore(self.path,self.master).whoami(a)
        with self.assertRaises(Unavailable): ZeroTrustStore(self.path,secrets.token_bytes(32)).whoami(a)
        old=self.path.with_name("old.sqlite")
        initialize_rbac(old,self.master)
        with self.assertRaises(Unavailable): ZeroTrustStore(old,self.master).register_tenant("DEMO-C")
        with self.assertRaises(FileExistsError): initialize_zero_trust(old,self.master)


if __name__=="__main__":
    unittest.main()
