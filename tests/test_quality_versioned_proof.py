from dataclasses import replace
import hashlib
import hmac
import secrets
import unittest

from app.identity import Unavailable
from app.quality_execution import Approval
from app.quality_versioned_proof import KeyVersion,VersionedSigner,versioned_payload
from scripts.ci_quality_versioned_proof import SocketVersionedTransport


class VersionTests(unittest.TestCase):
    def setUp(self):
        self.keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
        self.a=Approval("DEMO-A","DEMO-R-"+secrets.token_hex(16),secrets.token_hex(16),
                        secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
        self.clock=lambda:1800000000

    def test_canonical_version_bound(self):
        p=VersionedSigner(self.keys,clock=self.clock).issue(self.a)
        a=self.a
        expected="|".join(("QualityRPA/IND32-D3/document-approve/v1",a.tenant,a.record,a.intent,
                           a.instance,a.tag,a.author,a.reviewer,"1","1800000020","1")).encode("ascii")
        self.assertEqual(versioned_payload(a,1,p.expires),expected)
        self.assertTrue(hmac.compare_digest(p.mac,hmac.new(self.keys["DEMO-A"].key,expected,hashlib.sha256).hexdigest()))
        self.assertNotEqual(versioned_payload(a,2,p.expires),expected)

    def test_snapshot_stays_versioned_after_rotate(self):
        old=VersionedSigner(self.keys,clock=self.clock)
        self.keys["DEMO-A"]=KeyVersion(2,secrets.token_bytes(32))
        current=VersionedSigner(self.keys,clock=self.clock)
        self.assertEqual(old.issue(self.a).version,1)
        self.assertEqual(current.issue(self.a).version,2)
        self.assertNotEqual(old.issue(self.a).mac,current.issue(self.a).mac)
        b=replace(self.a,tenant="DEMO-B")
        self.assertEqual(old.issue(b),current.issue(b))

    def test_version_and_key_validation(self):
        for version in (0,-1,True,1.5,1_000_000_000):
            with self.assertRaises(Unavailable):
                VersionedSigner({**self.keys,"DEMO-A":KeyVersion(version,secrets.token_bytes(32))})
            with self.assertRaises(Unavailable):
                versioned_payload(self.a,version,1800000020)
        with self.assertRaises(Unavailable):
            VersionedSigner({**self.keys,"DEMO-A":KeyVersion(1,b"x")})
        with self.assertRaises(Unavailable):
            VersionedSigner({**self.keys,"DEMO-A":KeyVersion(2,self.keys["DEMO-B"].key)})

    def test_unknown_tenant_denied(self):
        with self.assertRaises(Unavailable):
            VersionedSigner(self.keys,clock=self.clock).issue(replace(self.a,tenant="DEMO-C"))

    def test_redacted_repr(self):
        signer=VersionedSigner(self.keys,clock=self.clock)
        p=signer.issue(self.a)
        for key in self.keys.values():
            self.assertNotIn(key.key.hex(),repr(key))
            self.assertNotIn(repr(key.key),repr(key))
            self.assertNotIn(key.key.hex(),repr(signer))
        self.assertNotIn(p.mac,repr(p))

    def test_transport_no_downgrade(self):
        p=VersionedSigner(self.keys,clock=self.clock).issue(self.a)
        sql=SocketVersionedTransport.statement(p)
        self.assertIn("qrp_transition.approve_versioned_document(",sql)
        self.assertNotIn("qrp_transition.approve_signed_document(",sql)
        self.assertIn(p.mac,sql)
        with self.assertRaises(Unavailable):
            SocketVersionedTransport.statement(replace(p,version=True))


if __name__=="__main__":
    unittest.main()
