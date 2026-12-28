"""IND22-B real TOTP primitives and durable local identity boundary."""
import base64
from concurrent.futures import ThreadPoolExecutor
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import IdentityStore, initialize, Denied, Forbidden, Limited, Unavailable, LOGIN_WINDOW, LOGIN_LIMIT
from app.identity_mfa import (MFAStore, initialize_mfa, totp_at, _match, STEP,
    create_master_file, load_master)


class MFATests(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.path = Path(tmp.name)/"mfa.sqlite"
        self.master = secrets.token_bytes(32)
        self.password = secrets.token_urlsafe(32)
        self.now = 1_800_000_000
        self.store = self.reopen()
        initialize_mfa(self.path,self.master)
        self.tenant = "DEMO-ORG"
        self.user = "DEMO-USER"

    def reopen(self):
        return MFAStore(self.path,self.master,clock=lambda:self.now)

    def provision(self,tenant=None,user=None):
        return self.store.provision(tenant or self.tenant,user or self.user,"administrador",self.password)

    def code(self,enrolment,delta=0):
        return totp_at(base64.b32decode(enrolment.manual_seed),self.now//STEP+delta)

    def activate(self,enrolment,tenant=None,user=None):
        self.store.activate(tenant or self.tenant,user or self.user,self.password,self.code(enrolment))
        self.now += STEP

    def login(self,enrolment,tenant=None,user=None,password=None,delta=0):
        return self.store.login(tenant or self.tenant,user or self.user,password or self.password,self.code(enrolment,delta))

    def test_rfc6238_sha1_reference_vectors(self):
        # RFC 6238 Appendix B, standard public test vector, never a real credential.
        vector = bytes(range(49,58))+bytes([48])+bytes(range(49,58))+bytes([48])
        for timestamp, code in ((59,"94287082"),(1111111109,"07081804"),(1111111111,"14050471"),
            (1234567890,"89005924"),(2000000000,"69279037"),(20000000000,"65353130")):
            with self.subTest(timestamp=timestamp):
                self.assertEqual(totp_at(vector,timestamp//30,8),code)

    def test_activation_is_required_and_activation_code_is_consumed(self):
        enrolment = self.provision()
        with self.assertRaises(Denied):
            self.login(enrolment)
        self.store.activate(self.tenant,self.user,self.password,self.code(enrolment))
        with self.assertRaises(Denied):
            self.login(enrolment)
        self.now+=STEP
        token=self.login(enrolment)
        self.assertTrue(self.store.whoami(token)["mfa_verified"])
        self.assertFalse(self.store.whoami(token)["acesso_dados_operacionais"])

    def test_password_and_totp_required_no_recovery_login(self):
        enrolment=self.provision()
        self.activate(enrolment)
        with self.assertRaises(Denied):
            self.login(enrolment,password=secrets.token_urlsafe(32))
        with self.assertRaises(Denied):
            self.store.login(self.tenant,self.user,self.password,enrolment.recovery_codes[0])
        wrong = ("0" if self.code(enrolment)[0] != "0" else "1")+self.code(enrolment)[1:]
        # Exclude the negligible chance of matching an adjacent step.
        while wrong in {self.code(enrolment,i) for i in (-1,0,1)}:
            wrong=str((int(wrong)+1)%1_000_000).zfill(6)
        with self.assertRaises(Denied):
            self.store.login(self.tenant,self.user,self.password,wrong)
        self.login(enrolment)

    def test_parallel_replay_and_restart(self):
        enrolment=self.provision()
        self.activate(enrolment)
        code=self.code(enrolment)
        def attempt(_):
            try:
                return self.reopen().login(self.tenant,self.user,self.password,code)
            except Denied:
                return None
        with ThreadPoolExecutor(max_workers=2) as pool:
            tokens=list(pool.map(attempt,range(2)))
        self.assertEqual(sum(t is not None for t in tokens),1)
        with self.assertRaises(Denied):
            self.reopen().login(self.tenant,self.user,self.password,code)
        self.now-=STEP
        with self.assertRaises(Denied):
            self.reopen().login(self.tenant,self.user,self.password,code)

    def test_window_and_consumed_step(self):
        seed=secrets.token_bytes(20)
        step=self.now//STEP
        for offset in (-1,0,1):
            code=totp_at(seed,step+offset)
            self.assertEqual(_match(seed,code,self.now,step-2),step+offset)
            self.assertIsNone(_match(seed,code,self.now,step+offset))
        code=totp_at(seed,step-2)
        while code in {totp_at(seed,step+i) for i in (-1,0,1)}:
            seed=secrets.token_bytes(20);code=totp_at(seed,step-2)
        self.assertIsNone(_match(seed,code,self.now,step-10))

    def test_tenant_specific_seeds_and_no_cross_tenant_directory(self):
        a=self.provision()
        b=self.provision("DEMO-OTHER",self.user)
        self.assertNotEqual(a.manual_seed,b.manual_seed)
        self.activate(a)
        self.activate(b,"DEMO-OTHER",self.user)
        ta=self.login(a)
        tb=self.login(b,"DEMO-OTHER",self.user)
        self.assertEqual(self.store.whoami(ta)["empresa_demo"],self.tenant)
        self.assertEqual(self.store.whoami(tb)["empresa_demo"],"DEMO-OTHER")
        self.assertNotIn("DEMO-OTHER",str(self.store.list_audit(ta)))
        with self.assertRaises(Denied):
            self.store.recover("DEMO-OTHER",self.user,self.password,a.recovery_codes[0])

    def test_recovery_revokes_sessions_rotates_seed_and_requires_new_activation(self):
        a=self.provision()
        self.activate(a)
        token=self.login(a)
        with self.assertRaises(Denied):
            self.store.recover(self.tenant,self.user,secrets.token_urlsafe(32),a.recovery_codes[0])
        b=self.store.recover(self.tenant,self.user,self.password,a.recovery_codes[0])
        self.assertNotEqual(a.manual_seed,b.manual_seed)
        self.assertTrue(set(a.recovery_codes).isdisjoint(b.recovery_codes))
        with self.assertRaises(Denied):
            self.store.whoami(token)
        self.now+=LOGIN_WINDOW
        for code in a.recovery_codes[:2]:
            with self.assertRaises(Denied):
                self.store.recover(self.tenant,self.user,self.password,code)
        with self.assertRaises(Denied):
            self.login(b)
        self.activate(b)
        self.login(b)

    def test_no_password_only_reset_and_disabled_identity(self):
        enrolment=self.provision()
        self.activate(enrolment)
        token=self.login(enrolment)
        with self.assertRaises(Forbidden):
            self.store.reset(self.tenant,self.user,self.password)
        self.store.disable(self.tenant,self.user)
        with self.assertRaises(Denied):
            self.store.whoami(token)
        self.now+=LOGIN_WINDOW
        with self.assertRaises(Denied):
            self.login(enrolment)
        with self.assertRaises(Denied):
            self.store.recover(self.tenant,self.user,self.password,enrolment.recovery_codes[0])

    def test_master_wrong_and_downgrade_schema_denied(self):
        enrolment=self.provision()
        self.activate(enrolment)
        token=self.login(enrolment)
        with self.assertRaises(Unavailable):
            MFAStore(self.path,secrets.token_bytes(32)).whoami(token)
        with self.assertRaises(Unavailable):
            IdentityStore(self.path).whoami(token)
        other=self.path.with_name("v1.sqlite")
        initialize(other)
        with self.assertRaises(Unavailable):
            MFAStore(other,self.master).whoami(token)
        before=self.path.read_bytes()
        with self.assertRaises(FileExistsError):
            initialize_mfa(self.path,self.master)
        self.assertEqual(before,self.path.read_bytes())

    def test_secrets_not_persisted(self):
        enrolment=self.provision()
        self.assertNotIn(enrolment.manual_seed,repr(enrolment))
        self.activate(enrolment)
        token=self.login(enrolment)
        db=self.path.read_bytes()
        for value in (self.master,base64.b32decode(enrolment.manual_seed),enrolment.manual_seed.encode(),
                      token.encode(),self.password.encode(),*(code.encode() for code in enrolment.recovery_codes)):
            self.assertNotIn(value,db)
        audit=str(self.store.list_audit(token))
        self.assertIn("mfa_activated",audit)
        self.assertNotIn(enrolment.manual_seed,audit)

    def test_key_file_missing_bad_size_and_collision(self):
        key=self.path.with_name("private.key")
        env={"QUALITYRPA_MFA_KEY_FILE":str(key),"QUALITYRPA_IDENTITY_PATH":str(self.path)}
        with self.assertRaises(Unavailable):
            load_master(env)
        create_master_file(env)
        material=load_master(env)
        with self.assertRaises(FileExistsError):
            create_master_file(env)
        self.assertEqual(load_master(env),material)
        key.write_bytes(b"x")
        with self.assertRaises(Unavailable):
            load_master(env)
        env["QUALITYRPA_MFA_KEY_FILE"]=str(self.path)
        with self.assertRaises(Unavailable):
            load_master(env)
        if os.name != "nt":
            env["QUALITYRPA_MFA_KEY_FILE"]=str(key)
            key.write_bytes(material)
            key.chmod(0o644)
            with self.assertRaises(Unavailable):
                load_master(env)

    def test_persistent_shared_attempt_limit(self):
        enrolment=self.provision()
        self.activate(enrolment)
        # Activation consumed one slot; all subsequent modes share this bucket.
        for _ in range(LOGIN_LIMIT-1):
            with self.assertRaises(Denied):
                self.login(enrolment,password=secrets.token_urlsafe(32))
        with self.assertRaises(Limited):
            self.reopen().login(self.tenant,self.user,self.password,self.code(enrolment))
        with self.assertRaises(Limited):
            self.reopen().recover(self.tenant,self.user,self.password,enrolment.recovery_codes[0])
        self.now+=LOGIN_WINDOW
        self.login(enrolment)
