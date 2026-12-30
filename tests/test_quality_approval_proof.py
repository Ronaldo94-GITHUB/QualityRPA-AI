from dataclasses import replace
import hashlib
import hmac
import secrets
import unittest

from app.identity import Unavailable
from app.quality_execution import Approval
from app.quality_approval_proof import Signer, SignedApprovalWriter, canonical
from scripts.ci_quality_approval_proof import SocketProofTransport


class ProofTests(unittest.TestCase):
    def setUp(self):
        self.keys={t:secrets.token_bytes(32) for t in ("DEMO-A","DEMO-B")}
        self.a=Approval("DEMO-A","DEMO-R-"+secrets.token_hex(16),secrets.token_hex(16),
                        secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
        self.signer=Signer(self.keys,clock=lambda:1800000000)

    def test_canonical_and_mac(self):
        a=self.a
        p=self.signer.issue(a)
        fields=("QualityRPA/IND32-D1/document-approve/v1","DEMO-A",a.record,a.intent,
                a.instance,a.tag,"DEMO-AUTHOR","DEMO-REVIEWER","1","1800000020")
        expected="|".join(fields).encode("ascii")
        self.assertEqual(canonical(a,p.expires),expected)
        self.assertTrue(hmac.compare_digest(p.mac,hmac.new(self.keys["DEMO-A"],expected,hashlib.sha256).hexdigest()))
        self.assertEqual(p.expires,1800000020)

    def test_each_binding_changes_mac(self):
        a=self.a
        original=self.signer.issue(a)
        changes=(replace(a,tenant="DEMO-B"),replace(a,record="DEMO-R-"+secrets.token_hex(16)),
                 replace(a,intent=secrets.token_hex(16)),replace(a,instance=secrets.token_hex(16)),
                 replace(a,tag=secrets.token_hex(32)),replace(a,author="DEMO-OTHER"),
                 replace(a,reviewer="DEMO-OTHER"))
        for other in changes:
            with self.subTest(field=other!=a):
                self.assertNotEqual(self.signer.issue(other).mac,original.mac)
        self.assertNotEqual(Signer(self.keys,clock=lambda:1800000001).issue(a).mac,original.mac)

    def test_malformed_inputs_rejected(self):
        a=self.a
        for other in (replace(a,tenant="DEMO-C"),replace(a,record="bad"),
                      replace(a,intent="bad"),replace(a,instance="bad"),replace(a,tag="bad"),
                      replace(a,author="DEMO-A|B"),replace(a,reviewer=a.author),
                      replace(a,version=True),replace(a,version=2)):
            with self.assertRaises(Unavailable):
                self.signer.issue(other)
        for deadline in (True,-1,0,1.5,10_000_000_000):
            with self.assertRaises(Unavailable):
                canonical(a,deadline)

    def test_reused_or_short_key_denied(self):
        for keys in ({"DEMO-A":self.keys["DEMO-A"]},
                     {"DEMO-A":self.keys["DEMO-A"],"DEMO-B":self.keys["DEMO-A"]},
                     {"DEMO-A":b"x","DEMO-B":self.keys["DEMO-B"]}):
            with self.assertRaises(Unavailable):
                Signer(keys)

    def test_transport_only_gets_proof(self):
        class Capture:
            def submit(inner,p):
                inner.proof=p
                return "committed"
        transport=Capture()
        writer=SignedApprovalWriter(self.signer,transport)
        self.assertEqual(writer.apply(self.a),"committed")
        self.assertEqual(transport.proof.approval,self.a)
        for key in self.keys.values():
            self.assertNotIn(key.hex(),repr(transport.proof))
            self.assertNotIn(key.hex(),repr(self.signer))

    def test_sql_adapter_uses_signed_function_only(self):
        p=self.signer.issue(self.a)
        sql=SocketProofTransport.statement(p)
        self.assertIn("qrp_transition.approve_signed_document(",sql)
        self.assertNotIn("qrp_transition.approve_document(",sql)
        self.assertIn(p.mac,sql)
        with self.assertRaises(Unavailable):
            SocketProofTransport.statement(replace(p,mac="invalid"))

    def test_clock_refuses_invalid(self):
        for value in (True,-1,float("nan"),float("inf"),None):
            with self.assertRaises(Unavailable):
                Signer(self.keys,clock=lambda:value).issue(self.a)


if __name__=="__main__":
    unittest.main()
