"""Identity pilot: real scrypt, SQLite transactions, durable consumption and isolation."""
import os
from contextlib import closing
from pathlib import Path
import sqlite3
import secrets
from tempfile import TemporaryDirectory
import unittest
from concurrent.futures import ThreadPoolExecutor

from app.identity import (IdentityStore, initialize, configured_path, Denied,
    Forbidden, Limited, Unavailable, IDLE_TTL, ABSOLUTE_TTL, LOGIN_LIMIT,
    GLOBAL_LIMIT, GLOBAL_WINDOW, LOGIN_WINDOW)


class IdentityCoreTests(unittest.TestCase):
    def setUp(self):
        temp=TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.path=Path(temp.name)/"identity.sqlite"
        self.now=1_800_000_000
        self.store=IdentityStore(self.path,clock=lambda:self.now)
        self.password=secrets.token_urlsafe(32)
        initialize(self.path)

    def create(self,tenant="DEMO-ORG1",user="DEMO-USER1",role="administrador"):
        return self.store.provision(tenant,user,role,self.password)

    def login(self,code,tenant="DEMO-ORG1",user="DEMO-USER1",password=None):
        return self.store.login(tenant,user,self.password if password is None else password,code)

    def test_no_plaintext_credentials_and_no_implicit_creation(self):
        codes=self.create()
        token=self.login(codes[0])
        raw=self.path.read_bytes()
        for secret in [self.password,*codes,token]:
            self.assertNotIn(secret.encode(),raw)
        with closing(sqlite3.connect(self.path)) as db, db:
            salt,hashed=db.execute("SELECT salt,password_hash FROM identities").fetchone()
            self.assertEqual((len(salt),len(hashed)),(16,32))
            self.assertEqual(db.execute("SELECT count(*) FROM login_codes").fetchone()[0],7)
        with self.assertRaises(Unavailable):
            IdentityStore(self.path.with_name("absent.sqlite")).whoami(token)
        self.assertFalse(self.path.with_name("absent.sqlite").exists())

    def test_wrong_password_does_not_consume_code_and_replay_denied_after_restart(self):
        codes=self.create()
        with self.assertRaises(Denied):
            self.login(codes[0],password="invalid password fixture")
        token=self.login(codes[0])
        reopened=IdentityStore(self.path,clock=lambda:self.now)
        self.assertEqual(reopened.whoami(token)["empresa_demo"],"DEMO-ORG1")
        with self.assertRaises(Denied):
            reopened.login("DEMO-ORG1","DEMO-USER1",self.password,codes[0])

    def test_code_is_atomic_under_parallel_retry(self):
        codes=self.create()
        def attempt():
            try:
                return self.login(codes[0])
            except Denied:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            results=list(pool.map(lambda _:attempt(),range(2)))
        self.assertEqual(sum(r is not None for r in results),1)

    def test_same_user_code_in_other_tenant_and_role_boundaries(self):
        first=self.create()
        second=self.create("DEMO-ORG2","DEMO-USER1","administrador")
        worker=self.create("DEMO-ORG1","DEMO-WORKER","colaborador")
        a=self.login(first[0])
        b=self.login(second[0],tenant="DEMO-ORG2")
        w=self.login(worker[0],user="DEMO-WORKER")
        self.assertEqual({u["usuario_demo"] for u in self.store.list_users(a)},{"DEMO-USER1","DEMO-WORKER"})
        self.assertEqual({u["usuario_demo"] for u in self.store.list_users(b)},{"DEMO-USER1"})
        self.assertTrue(all(e["usuario_demo"]!="DEMO-WORKER" for e in self.store.list_audit(b)))
        with self.assertRaises(Forbidden):
            self.store.list_users(w)
        with self.assertRaises(Forbidden):
            self.store.list_audit(w)
        with self.assertRaises(Denied):
            self.login(first[1],tenant="DEMO-ORG2")
        self.assertFalse(self.store.whoami(a)["acesso_dados_operacionais"])

    def test_idle_and_absolute_expiration(self):
        codes=self.create()
        token=self.login(codes[0])
        self.now+=IDLE_TTL
        with self.assertRaises(Denied):
            self.store.whoami(token)
        token=self.login(codes[1])
        for _ in range(ABSOLUTE_TTL//(IDLE_TTL-1)):
            self.now+=IDLE_TTL-1
            self.store.whoami(token)
        self.now+=ABSOLUTE_TTL%(IDLE_TTL-1)
        with self.assertRaises(Denied):
            self.store.whoami(token)

    def test_logout_reset_disable_and_isolated_revocation(self):
        codes=self.create()
        other=self.create("DEMO-ORG2","DEMO-USER1")
        a,b=self.login(codes[0]),self.login(codes[1])
        c=self.login(other[0],tenant="DEMO-ORG2")
        self.store.revoke(a)
        with self.assertRaises(Denied):
            self.store.whoami(a)
        self.store.whoami(b)
        self.store.revoke(b,all_sessions=True)
        with self.assertRaises(Denied):
            self.store.whoami(b)
        self.store.whoami(c)
        t=self.login(codes[2])
        rotated=self.store.reset("DEMO-ORG1","DEMO-USER1","Another-Unique-Synthetic-Password")
        with self.assertRaises(Denied):
            self.store.whoami(t)
        with self.assertRaises(Denied):
            self.login(codes[3])
        t=self.login(rotated[0],password="Another-Unique-Synthetic-Password")
        self.store.disable("DEMO-ORG1","DEMO-USER1")
        with self.assertRaises(Denied):
            self.store.whoami(t)
        with self.assertRaises(Denied):
            self.login(rotated[1],password="Another-Unique-Synthetic-Password")
        self.store.whoami(c)

    def test_durable_per_account_rate_limit(self):
        codes=self.create()
        for _ in range(LOGIN_LIMIT):
            with self.assertRaises(Denied):
                self.login(codes[0],password="fixture-wrong")
        reopened=IdentityStore(self.path,clock=lambda:self.now)
        with self.assertRaises(Limited):
            reopened.login("DEMO-ORG1","DEMO-USER1",self.password,codes[0])
        self.now+=LOGIN_WINDOW
        self.login(codes[0])

    def test_global_limit_and_unknown_buckets_are_bounded(self):
        # Reserve quota directly for the global limit; the real KDF and public
        # login path are exercised by the other tests.
        for index in range(GLOBAL_LIMIT):
            self.create("DEMO-GLOBAL",f"DEMO-U{index}","leitor")
            self.store._reserve_login("DEMO-GLOBAL",f"DEMO-U{index}",self.now)
        with self.assertRaises(Limited):
            self.store._reserve_login("DEMO-ORG1","DEMO-NOTKNOWN",self.now)
        self.now+=GLOBAL_WINDOW
        for index in range(LOGIN_LIMIT):
            self.store._reserve_login("DEMO-ORG1",f"DEMO-UNKNOWN{index}",self.now)
        with self.assertRaises(Limited):
            self.store._reserve_login("DEMO-ORG1","DEMO-ANOTHER",self.now)
        with closing(sqlite3.connect(self.path)) as db, db:
            self.assertEqual(db.execute("SELECT count FROM attempts WHERE bucket='unknown'").fetchone()[0],LOGIN_LIMIT)

    def test_ledger_collision_hardlink_and_schema_preservation(self):
        env={"QUALITYRPA_IDENTITY_PATH":str(self.path),"QUALITYRPA_HISTORY_PATH":str(self.path)}
        with self.assertRaises(Unavailable):
            configured_path(env)
        other=self.path.with_name("other.sqlite")
        with closing(sqlite3.connect(other)) as db, db:
            db.execute("CREATE TABLE ledger(value TEXT)")
        before=other.read_bytes()
        with self.assertRaises(Unavailable):
            IdentityStore(other).whoami("A"*43)
        self.assertEqual(other.read_bytes(),before)
        with self.assertRaises(FileExistsError):
            initialize(other)
        self.assertEqual(other.read_bytes(),before)
        alias=self.path.with_name("alias.sqlite")
        try:
            os.link(self.path,alias)
        except OSError:
            return
        with self.assertRaises(Unavailable):
            configured_path({"QUALITYRPA_IDENTITY_PATH":str(self.path),"QUALITYRPA_INVENTORY_PATH":str(alias)})

    def test_audit_contains_no_credential_and_scopes_to_tenant(self):
        codes=self.create()
        token=self.login(codes[0])
        audit=self.store.list_audit(token)
        self.assertEqual(audit[0]["evento"],"login_succeeded")
        self.assertEqual(audit[1]["evento"],"provisioned")
        for secret in (token,codes[0],self.password):
            self.assertNotIn(secret,str(audit))
