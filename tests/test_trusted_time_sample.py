import unittest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from app.trusted_time_sample import TimeGuard, Denied, payload, MAX_AGE_MS

BASE=1800000000000

class TimeGuardTests(unittest.TestCase):
    def setUp(self):
        self.signer=Ed25519PrivateKey.generate()
        self.guard=TimeGuard(self.signer.public_key())

    def sample(self,ch,utc=BASE,uncertainty=50,key=None):
        return dict(nonce=ch.nonce,utc_ms=utc,uncertainty_ms=uncertainty,
                    signature=(key or self.signer).sign(payload(ch.nonce,utc,uncertainty)))

    def anchor(self):
        ch=self.guard.challenge(1000)
        self.guard.accept(self.sample(ch),1100)

    def test_valid_signed_time_and_uncertainty(self):
        self.anchor()
        self.assertEqual(self.guard.now_bounds(1200,BASE+100),(BASE-50,BASE+250))

    def test_no_time_sample_fails_closed(self):
        with self.assertRaises(Denied): self.guard.now_bounds(1000,BASE)

    def test_untrusted_signer(self):
        ch=self.guard.challenge(1000)
        with self.assertRaises(Denied): self.guard.accept(self.sample(ch,key=Ed25519PrivateKey.generate()),1100)

    def test_tampered_timestamp(self):
        ch=self.guard.challenge(1000); sample=self.sample(ch); sample["utc_ms"]+=1000
        with self.assertRaises(Denied): self.guard.accept(sample,1100)

    def test_challenge_replay(self):
        ch=self.guard.challenge(1000); sample=self.sample(ch)
        self.guard.accept(sample,1100)
        self.guard.challenge(1200)
        with self.assertRaises(Denied): self.guard.accept(sample,1300)

    def test_excessive_network_delay(self):
        ch=self.guard.challenge(1000)
        with self.assertRaises(Denied): self.guard.accept(self.sample(ch),3001)

    def test_excessive_uncertainty(self):
        ch=self.guard.challenge(1000); sample=self.sample(ch); sample["uncertainty_ms"]=1001
        with self.assertRaises(Denied): self.guard.accept(sample,1100)

    def test_monotonic_regression_freezes(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.now_bounds(1099,BASE)
        with self.assertRaises(Denied): self.guard.challenge(1200)

    def test_wall_clock_backward_jump(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.now_bounds(1200,BASE-10000)

    def test_wall_clock_forward_jump(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.now_bounds(1200,BASE+10000)

    def test_anchor_expiration_without_fallback(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.now_bounds(1101+MAX_AGE_MS,BASE+MAX_AGE_MS)
        with self.assertRaises(Denied): self.guard.challenge(1200+MAX_AGE_MS)

    def test_valid_window(self):
        self.anchor()
        self.assertTrue(self.guard.permitted_window(1200,BASE+100,BASE-1000,BASE+1000))

    def test_expiry_boundary_uncertainty_denied(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.permitted_window(1200,BASE+100,BASE-1000,BASE+250)

    def test_start_boundary_uncertainty_denied(self):
        self.anchor()
        with self.assertRaises(Denied): self.guard.permitted_window(1200,BASE+100,BASE,BASE+1000)

    def test_refresh_rejects_signed_clock_regression(self):
        self.anchor(); ch=self.guard.challenge(1200)
        with self.assertRaises(Denied): self.guard.accept(self.sample(ch,BASE-10000),1300)
        with self.assertRaises(Denied): self.guard.now_bounds(1400,BASE+300)

    def test_refresh_rejects_signed_forward_jump(self):
        self.anchor(); ch=self.guard.challenge(1200)
        with self.assertRaises(Denied): self.guard.accept(self.sample(ch,BASE+10000),1300)

    def test_refresh_cannot_lower_prior_bound(self):
        self.anchor(); ch=self.guard.challenge(1200)
        with self.assertRaises(Denied): self.guard.accept(self.sample(ch,BASE+200,uncertainty=500),1300)

    def test_consistent_refresh(self):
        self.anchor(); ch=self.guard.challenge(1200)
        self.guard.accept(self.sample(ch,BASE+200),1300)
        self.assertEqual(self.guard.now_bounds(1400,BASE+300),(BASE+150,BASE+450))

    def test_bad_refresh_invalidates_old_anchor(self):
        self.anchor(); ch=self.guard.challenge(1200); sample=self.sample(ch); sample["signature"]=b"x"*64
        with self.assertRaises(Denied): self.guard.accept(sample,1300)
        with self.assertRaises(Denied): self.guard.now_bounds(1400,BASE+300)

if __name__=="__main__":
    unittest.main(verbosity=2)
