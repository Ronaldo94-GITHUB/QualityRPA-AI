from dataclasses import asdict
import hashlib
import hmac
import secrets
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_execution import Approval
from app.quality_versioned_proof import KeyVersion,versioned_payload
from scripts.ci_quality_process_boundary import (
    ProcessSigner,ProcessService,invoke,pack,unpack,sign_request,proof,LIMIT
)


class ProcessTests(unittest.TestCase):
    def setUp(self):
        self.keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
        self.a=Approval("DEMO-A","DEMO-R-"+secrets.token_hex(16),secrets.token_hex(16),
                        secrets.token_hex(16),secrets.token_hex(32),"DEMO-AUTHOR","DEMO-REVIEWER",1)
        self.credentials={t:secrets.token_urlsafe(32) for t in self.keys}

    def test_actual_signer_subprocess(self):
        p=ProcessSigner(self.keys).issue(self.a)
        self.assertEqual(p.approval,self.a)
        self.assertTrue(hmac.compare_digest(p.mac,hmac.new(self.keys["DEMO-A"].key,
            versioned_payload(self.a,p.version,p.expires),hashlib.sha256).hexdigest()))

    def test_signer_only_gets_one_tenant_key(self):
        def fake(mode,request):
            self.assertEqual(mode,"sign")
            self.assertEqual(set(request),{"approval","version","key"})
            self.assertEqual(request["key"],self.keys["DEMO-A"].key.hex())
            self.assertNotIn(self.keys["DEMO-B"].key.hex(),repr(request))
            self.assertNotIn(self.credentials["DEMO-A"],repr(request))
            return sign_request(request,clock=lambda:1800000000)
        with patch("scripts.ci_quality_process_boundary.invoke",side_effect=fake):
            self.assertEqual(ProcessSigner(self.keys).issue(self.a).approval,self.a)

    def test_executor_receives_proof_and_only_own_database_password(self):
        p=proof(sign_request({"approval":asdict(self.a),"version":1,"key":self.keys["DEMO-A"].key.hex()},
                             clock=lambda:1800000000))
        service=ProcessService("/synthetic/bin","/synthetic/socket","execute",self.credentials)
        def fake(mode,request):
            self.assertEqual(mode,"execute")
            self.assertEqual(set(request),{"proof","connection"})
            self.assertEqual(request["connection"]["password"],self.credentials["DEMO-A"])
            self.assertNotIn(self.credentials["DEMO-B"],repr(request))
            self.assertNotIn(self.keys["DEMO-A"].key.hex(),repr(request))
            return {"result":"committed"}
        with patch("scripts.ci_quality_process_boundary.invoke",side_effect=fake):
            self.assertEqual(service.submit(p),"committed")

    def test_reader_has_no_dispatch(self):
        service=ProcessService("/synthetic/bin","/synthetic/socket","read",self.credentials)
        with patch("scripts.ci_quality_process_boundary.invoke") as call:
            with self.assertRaises(Unavailable):
                service.submit(None)
            call.assert_not_called()

    def test_protocol_duplicate_and_oversize_denied(self):
        for raw in (b'{"a":1,"a":2}',b" "*(LIMIT+1),b'{"a":NaN}',b"\xff"):
            with self.assertRaises(Unavailable):
                unpack(raw)

    def test_actual_worker_rejects_unexpected_secret_fields(self):
        with self.assertRaises(Unavailable):
            invoke("sign",{"approval":asdict(self.a),"version":1,"key":self.keys["DEMO-A"].key.hex(),"database_password":self.credentials["DEMO-A"]})

    def test_environment_command_and_descriptors(self):
        with patch("subprocess.run",return_value=SimpleNamespace(returncode=0,stderr=b"",stdout=pack({"result":"denied"}))) as run:
            invoke("execute",{"fixture":self.credentials["DEMO-A"]})
            args=run.call_args.args[0]
            kw=run.call_args.kwargs
            self.assertNotIn(self.credentials["DEMO-A"],repr(args))
            self.assertNotIn(self.credentials["DEMO-A"],repr(kw["env"]))
            self.assertTrue(kw["close_fds"])
            self.assertNotIn("PGPASSWORD",kw["env"])
            self.assertNotIn("PYTHONPATH",kw["env"])
            self.assertIn(self.credentials["DEMO-A"].encode(),kw["input"])

    def test_child_failure_generic(self):
        with patch("subprocess.run",return_value=SimpleNamespace(returncode=1,stderr=b"private fixture",stdout=b"")):
            with self.assertRaises(Unavailable) as exc:
                invoke("read",{})
            self.assertNotIn("fixture",str(exc.exception))

    def test_malicious_worker_binding_rejected(self):
        wrong=asdict(self.a)
        wrong["tenant"]="DEMO-B"
        response=sign_request({"approval":wrong,"version":1,"key":self.keys["DEMO-B"].key.hex()})
        with patch("scripts.ci_quality_process_boundary.invoke",return_value=response):
            with self.assertRaises(Unavailable):
                ProcessSigner(self.keys).issue(self.a)


if __name__=="__main__":
    unittest.main()
