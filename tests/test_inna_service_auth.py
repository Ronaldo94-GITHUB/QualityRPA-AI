from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import secrets
import unittest
from uuid import uuid4

from app.inna_loss_contract import ContractError
from app.inna_service_auth import (
    AuthRejected, METHOD, PATH, SCOPE, ReplayWindow, SyntheticCredential,
    SyntheticServiceVerifier, sign_fixture,
)

BODY = (Path(__file__).resolve().parents[1] / "integrations/inna/example.synthetic.json").read_bytes()
NOW = 1_800_000_000
TENANT = "synthetic-tenant-a"
OTHER = "synthetic-tenant-b"


class ServiceAuthTests(unittest.TestCase):
    def setUp(self):
        self.now = NOW
        self.key = SyntheticCredential("synthetic-key-a", secrets.token_bytes(32),
                                       TENANT, SCOPE, NOW-300, NOW+300)
        self.verifier = self.make(self.key)

    def make(self, *keys, replay=None):
        return SyntheticServiceVerifier(keys, clock=lambda: self.now, replay=replay)

    def sign(self, body=BODY, key=None, timestamp=NOW, nonce=None):
        return sign_fixture(body, key or self.key, timestamp, nonce or str(uuid4()))

    def test_authenticated_advisory(self):
        result = self.verifier.verify_and_estimate(BODY, self.sign(), expected_tenant=TENANT)
        self.assertEqual(result["estimated_total_cost_cents"], 27000)
        self.assertIs(result["review_required"], True)
        self.assertIs(result["action_authorized"], False)

    def test_secret_not_in_repr_or_result(self):
        self.assertNotIn(repr(self.key.secret), repr(self.key))
        result = self.verifier.verify_and_estimate(BODY, self.sign(), expected_tenant=TENANT)
        self.assertNotIn("secret", result)
        self.assertNotIn("signature", result)

    def test_tampered_body_envelope_or_path(self):
        signed = self.sign()
        for body, envelope, method, path in (
            (BODY+b" ", signed, METHOD, PATH),
            (BODY, {**signed, "timestamp": NOW+1}, METHOD, PATH),
            (BODY, {**signed, "nonce": str(uuid4())}, METHOD, PATH),
            (BODY, {**signed, "signature": "0"*64}, METHOD, PATH),
            (BODY, signed, "GET", PATH),
            (BODY, signed, METHOD, PATH+"?extra=1"),
        ):
            with self.subTest(path=path, method=method), self.assertRaises(AuthRejected):
                self.verifier.authenticate(body, envelope, expected_tenant=TENANT,
                                           method=method, path=path)
        self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)

    def test_cross_tenant_rejected(self):
        signed = self.sign()
        with self.assertRaises(AuthRejected):
            self.verifier.verify_and_estimate(BODY, signed, expected_tenant=OTHER)
        self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)

    def test_invalid_credential_scope_revocation_and_expiration(self):
        for changed in (replace(self.key, revoked=True),
                        replace(self.key, scope="unrelated:read"),
                        replace(self.key, not_before=NOW+1),
                        replace(self.key, expires_at=NOW),
                        replace(self.key, secret=secrets.token_bytes(32)),
                        replace(self.key, tenant=OTHER)):
            with self.subTest(scope=changed.scope, revoked=changed.revoked), self.assertRaises(AuthRejected):
                self.make(changed).verify_and_estimate(BODY, self.sign(), expected_tenant=TENANT)
        with self.assertRaises(AuthRejected):
            self.make().verify_and_estimate(BODY, self.sign(), expected_tenant=TENANT)

    def test_rotation_accepts_new_key_and_rejects_revoked_old(self):
        new = replace(self.key, key_id="synthetic-key-new", secret=secrets.token_bytes(32))
        verifier = self.make(replace(self.key, revoked=True), new)
        with self.assertRaises(AuthRejected):
            verifier.verify_and_estimate(BODY, self.sign(), expected_tenant=TENANT)
        verifier.verify_and_estimate(BODY, self.sign(key=new), expected_tenant=TENANT)

    def test_outside_time_window(self):
        for timestamp in (NOW-61, NOW+61):
            with self.subTest(timestamp=timestamp), self.assertRaises(AuthRejected):
                self.verifier.verify_and_estimate(BODY, self.sign(timestamp=timestamp),
                                                  expected_tenant=TENANT)

    def test_window_boundaries_and_replay(self):
        for timestamp in (NOW-60, NOW+60):
            signed = self.sign(timestamp=timestamp)
            self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)
            with self.assertRaises(AuthRejected):
                self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)

    def test_nonce_expiry_and_clock_rollback_fail_closed(self):
        signed = self.sign()
        self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)
        self.now = NOW+61
        self.verifier.verify_and_estimate(BODY, self.sign(timestamp=self.now), expected_tenant=TENANT)
        self.now = NOW
        with self.assertRaises(AuthRejected):
            self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)

    def test_no_eviction_of_live_nonce(self):
        verifier = self.make(self.key, replay=ReplayWindow(1))
        signed = self.sign()
        verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)
        new = self.sign()
        with self.assertRaises(AuthRejected):
            verifier.verify_and_estimate(BODY, new, expected_tenant=TENANT)
        with self.assertRaises(AuthRejected):
            verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)
        self.now = NOW+61
        verifier.verify_and_estimate(BODY, self.sign(timestamp=self.now), expected_tenant=TENANT)

    def test_concurrent_replay_only_one_acceptance(self):
        signed = self.sign()
        def attempt(_):
            try:
                self.verifier.verify_and_estimate(BODY, signed, expected_tenant=TENANT)
                return 1
            except AuthRejected:
                return 0
        with ThreadPoolExecutor(max_workers=8) as pool:
            self.assertEqual(sum(pool.map(attempt, range(32))), 1)

    def test_invalid_envelope_fails_neutrally(self):
        signed = self.sign()
        for envelope in (None, {}, {**signed, "extra": "x"},
                         {**signed, "timestamp": True}, {**signed, "signature": "X"*64},
                         {**signed, "key_id": "unknown"}, {**signed, "nonce": "bad"}):
            with self.subTest(kind=type(envelope).__name__), self.assertRaisesRegex(
                    AuthRejected, "^Service authentication rejected$"):
                self.verifier.verify_and_estimate(BODY, envelope, expected_tenant=TENANT)

    def test_valid_signature_does_not_authorize_invalid_contract(self):
        body = b'{"mode":"production"}'
        signed = self.sign(body=body)
        with self.assertRaises(ContractError):
            self.verifier.verify_and_estimate(body, signed, expected_tenant=TENANT)
        with self.assertRaises(AuthRejected):
            self.verifier.verify_and_estimate(body, signed, expected_tenant=TENANT)

    def test_oversized_body_and_non_synthetic_tenant(self):
        with self.assertRaises(AuthRejected):
            self.sign(body=b"x"*8193)
        with self.assertRaises(AuthRejected):
            self.verifier.verify_and_estimate(BODY, self.sign(), expected_tenant="real-tenant")

    def test_registry_duplicate_ids_and_keys_rejected(self):
        for duplicate in (self.key, replace(self.key, key_id="synthetic-key-b"),
                          replace(self.key, secret=secrets.token_bytes(32))):
            with self.assertRaises(AuthRejected):
                self.make(self.key, duplicate)

    def test_invalid_credential_constructor(self):
        for changes in ({"secret": b"x"}, {"tenant": "real"}, {"key_id": "prod"},
                        {"expires_at": NOW-301}, {"revoked": 1}):
            with self.subTest(fields=list(changes)), self.assertRaises(AuthRejected):
                replace(self.key, **changes)
