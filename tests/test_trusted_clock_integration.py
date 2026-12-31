import base64
import secrets
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app.identity import Unavailable
from app.identity_mfa import STEP,totp_at
from app.provider_policy import initialize_provider_policy,LOCAL
from app.quality_review import initialize_quality_review
from app.secret_vault import KeyRing,key_id
from app.trusted_time_sample import payload,MAX_AGE_MS
from app.trusted_clock import TrustedClock
from app.trusted_time_stores import TrustedProviderPolicyStore,TrustedQualityReviewStore

BASE=1800000000500
class FixtureTime:
    def __init__(self):
        self.key=Ed25519PrivateKey.generate()
        self.mono=1000
        self.wall=BASE
        self.clock=TrustedClock(self.key.public_key(),monotonic_ms=lambda:self.mono,wall_ms=lambda:self.wall)
    def sample(self,ch,*,utc=None,uncertainty=10,key=None):
        utc=self.wall if utc is None else utc
        return dict(nonce=ch.nonce,utc_ms=utc,uncertainty_ms=uncertainty,
            signature=(key or self.key).sign(payload(ch.nonce,utc,uncertainty)))
    def sync(self):
        ch=self.clock.challenge()
        self.clock.accept(self.sample(ch))
    def step(self,seconds=STEP):
        self.mono+=seconds*1000;self.wall+=seconds*1000
        self.sync()
    @property
    def seconds(self): return self.wall//1000

class ClockTests(unittest.TestCase):
    def setUp(self): self.t=FixtureTime()
    def test_valid_sample_integer_second(self):
        self.t.sync(); self.assertEqual(self.t.clock(),BASE//1000)
    def test_missing_sample_blocks(self):
        with self.assertRaises(Unavailable): self.t.clock()
    def test_wrong_signer_blocks(self):
        ch=self.t.clock.challenge()
        with self.assertRaises(Unavailable): self.t.clock.accept(self.t.sample(ch,key=Ed25519PrivateKey.generate()))
    def test_forward_wall_jump_freezes(self):
        self.t.sync(); self.t.wall+=86400000
        with self.assertRaises(Unavailable): self.t.clock()
        self.t.wall=BASE
        with self.assertRaises(Unavailable): self.t.clock()
    def test_backward_wall_jump_freezes(self):
        self.t.sync(); self.t.wall-=86400000
        with self.assertRaises(Unavailable): self.t.clock()
    def test_monotonic_rollback(self):
        self.t.sync(); self.t.mono-=1
        with self.assertRaises(Unavailable): self.t.clock()
    def test_expired_anchor_cannot_refresh(self):
        self.t.sync(); self.t.mono+=MAX_AGE_MS+1;self.t.wall+=MAX_AGE_MS+1
        with self.assertRaises(Unavailable): self.t.clock.challenge()
    def test_ambiguous_integer_second_denied_without_rounding(self):
        self.t.wall=BASE-495; self.t.sync()
        with self.assertRaises(Unavailable): self.t.clock()
        self.t.mono+=100;self.t.wall+=100;self.assertEqual(self.t.clock(),BASE//1000)
    def test_malformed_refresh_blocks_old_anchor(self):
        self.t.sync(); ch=self.t.clock.challenge()
        with self.assertRaises(Unavailable): self.t.clock.accept({})
        with self.assertRaises(Unavailable): self.t.clock()
    def test_valid_refresh(self):
        self.t.sync(); self.t.step()
        self.assertEqual(self.t.clock(),BASE//1000+STEP)
    def test_replay_rejected(self):
        ch=self.t.clock.challenge();sample=self.t.sample(ch);self.t.clock.accept(sample)
        self.t.clock.challenge()
        with self.assertRaises(Unavailable): self.t.clock.accept(sample)
    def test_clock_source_error_redacted_and_frozen(self):
        self.t.sync()
        with patch.object(self.t.clock,"_wall",side_effect=RuntimeError("synthetic-private-detail")):
            with self.assertRaises(Unavailable) as err: self.t.clock()
        self.assertNotIn("private-detail",str(err.exception))
        with self.assertRaises(Unavailable): self.t.clock()
    def test_no_implicit_recover_on_restart(self):
        self.t.sync()
        fresh=TrustedClock(self.t.key.public_key(),monotonic_ms=lambda:self.t.mono,wall_ms=lambda:self.t.wall)
        with self.assertRaises(Unavailable): fresh()

class StoreTests(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup)
        self.path=Path(tmp.name)/"fixture.sqlite"
        self.t=FixtureTime()
        self.t.sync()
        self.master,self.audit,key=(secrets.token_bytes(32) for _ in range(3))
        self.ring=KeyRing([key]);self.active=key_id(key)
    def store(self,kind):
        init,cls=(initialize_provider_policy,TrustedProviderPolicyStore) if kind=="provider" else (initialize_quality_review,TrustedQualityReviewStore)
        a=init(self.path,self.master,self.ring,self.active,self.audit)
        self.s=cls(self.path,self.master,self.ring,self.audit,a,trusted_clock=self.t.clock)
        self.s.register_tenant("DEMO-A")
        return self.s
    def account(self,role,user,modules):
        password=secrets.token_urlsafe(32)
        e=self.s.provision("DEMO-A",user,role,password,modules)
        seed=base64.b32decode(e.manual_seed)
        self.s.activate("DEMO-A",user,password,totp_at(seed,self.t.seconds//STEP))
        self.t.step()
        return self.s.login("DEMO-A",user,password,totp_at(seed,self.t.seconds//STEP)),seed
    def test_provider_positive_local_query(self):
        self.store("provider");tok,_=self.account("administrador","DEMO-ADMIN",("inteligencia",))
        self.s.configure_provider(tok,True)
        result=self.s.query_topic(tok,LOCAL,"qualidade")
        self.assertFalse(result["conexao_externa"]);self.assertTrue(self.s.verify_integrity())
    def test_provider_forward_jump_no_action_or_audit_mutation(self):
        self.store("provider");tok,_=self.account("administrador","DEMO-ADMIN",("inteligencia",))
        self.s.configure_provider(tok,True);before=self.s.checkpoint
        self.t.wall+=86400000
        with patch("app.provider_policy.answer_query") as gateway:
            with self.assertRaises(Unavailable): self.s.query_topic(tok,LOCAL,"qualidade")
            gateway.assert_not_called()
        self.assertEqual(self.s.checkpoint,before);self.assertTrue(self.s.verify_integrity())
    def test_provider_stale_anchor_blocks_configuration(self):
        self.store("provider");tok,_=self.account("administrador","DEMO-ADMIN",("inteligencia",))
        before=self.s.checkpoint;self.t.mono+=MAX_AGE_MS+1;self.t.wall+=MAX_AGE_MS+1
        with self.assertRaises(Unavailable): self.s.configure_provider(tok,True)
        self.assertEqual(self.s.checkpoint,before)
    def test_quality_review_valid_mfa(self):
        self.store("review");a,_=self.account("analista","DEMO-AUTHOR",("nao-conformidades",));r,seed=self.account("gestor","DEMO-REVIEWER",("nao-conformidades",))
        intent=self.s.request_review(a,"nc-plan","DEMO-R-"+secrets.token_hex(16),1)["intencao_demo"]
        self.t.step()
        result=self.s.decide_review(r,intent,"accepted",True,totp_at(seed,self.t.seconds//STEP))
        self.assertEqual(result["estado"],"accepted");self.assertFalse(result["producao_autorizada"])
    def test_review_forward_jump_blocks_before_mutation(self):
        self.store("review");a,_=self.account("analista","DEMO-AUTHOR",("nao-conformidades",));r,seed=self.account("gestor","DEMO-REVIEWER",("nao-conformidades",))
        intent=self.s.request_review(a,"nc-plan","DEMO-R-"+secrets.token_hex(16),1)["intencao_demo"]
        before=self.s.checkpoint;self.t.wall+=86400000
        with self.assertRaises(Unavailable):
            self.s.decide_review(r,intent,"accepted",True,totp_at(seed,self.t.seconds//STEP))
        self.assertEqual(self.s.checkpoint,before);self.assertTrue(self.s.verify_integrity())
    def test_no_plain_clock_override(self):
        a=initialize_provider_policy(self.path,self.master,self.ring,self.active,self.audit)
        with self.assertRaises(Unavailable):
            TrustedProviderPolicyStore(self.path,self.master,self.ring,self.audit,a,trusted_clock=self.t.clock,clock=lambda:0)
    def test_wrong_adapter_rejected(self):
        a=initialize_provider_policy(self.path,self.master,self.ring,self.active,self.audit)
        with self.assertRaises(Unavailable):
            TrustedProviderPolicyStore(self.path,self.master,self.ring,self.audit,a,trusted_clock=lambda:BASE//1000)

if __name__=="__main__": unittest.main(verbosity=2)
