from dataclasses import asdict,replace
import hashlib
import hmac
import secrets
import time
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_document_lifecycle import Review
from app.quality_document_proof import payload
from app.quality_versioned_proof import KeyVersion
from scripts.ci_quality_document_process import ProcessDocumentSigner,ProcessDocumentService,invoke,sign_request,proof
from scripts.ci_quality_process_boundary import pack


class DocumentProcessTests(unittest.TestCase):
    def setUp(self):
        self.keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
        self.passwords={t:secrets.token_urlsafe(32) for t in self.keys}
        self.r=Review("DEMO-A","DEMO-R-"+"1"*32,"doc-approve",1,"2"*32,"3"*32,"4"*64,
                      "DEMO-AUTHOR","DEMO-REVIEWER","accepted")
        self.now=int(time.time())

    def test_actual_signer_subprocess(self):
        p=ProcessDocumentSigner(self.keys).issue(self.r,self.now,self.now+20)
        self.assertEqual(p.review,self.r)
        self.assertTrue(hmac.compare_digest(p.mac,hmac.new(self.keys["DEMO-A"].key,
            payload(self.r,1,p.issued,p.expires),hashlib.sha256).hexdigest()))

    def test_only_selected_key_dispatched(self):
        def fake(mode,req):
            self.assertEqual(mode,"sign")
            self.assertEqual(set(req),{"review","key_version","key","issued","deadline"})
            self.assertEqual(req["key"],self.keys["DEMO-A"].key.hex())
            self.assertNotIn(self.keys["DEMO-B"].key.hex(),repr(req))
            self.assertNotIn(self.passwords["DEMO-A"],repr(req))
            return sign_request(req,clock=lambda:self.now)
        with patch("scripts.ci_quality_document_process.invoke",side_effect=fake):
            self.assertEqual(ProcessDocumentSigner(self.keys).issue(self.r,self.now,self.now+10).expires,self.now+10)

    def test_executor_receives_only_own_password(self):
        p=proof(sign_request({"review":asdict(self.r),"key_version":1,"key":self.keys["DEMO-A"].key.hex(),
                            "issued":self.now,"deadline":self.now+20},clock=lambda:self.now))
        service=ProcessDocumentService("/synthetic/bin","/synthetic/socket","execute",self.passwords)
        def fake(mode,req):
            self.assertEqual(mode,"execute")
            self.assertEqual(set(req),{"proof","connection"})
            self.assertEqual(req["connection"]["password"],self.passwords["DEMO-A"])
            self.assertNotIn(self.keys["DEMO-A"].key.hex(),repr(req))
            self.assertNotIn(self.passwords["DEMO-B"],repr(req))
            return {"result":"committed"}
        with patch("scripts.ci_quality_document_process.invoke",side_effect=fake):
            self.assertEqual(service.submit(p),"committed")

    def test_reader_receives_no_proof_and_cannot_submit(self):
        service=ProcessDocumentService("/synthetic/bin","/synthetic/socket","read",self.passwords)
        def fake(mode,req):
            self.assertEqual(mode,"read")
            self.assertEqual(set(req),{"tenant","intent","connection"})
            self.assertEqual(req["connection"]["password"],self.passwords["DEMO-A"])
            self.assertNotIn(self.passwords["DEMO-B"],repr(req))
            return {"receipt":None}
        with patch("scripts.ci_quality_document_process.invoke",side_effect=fake) as call:
            self.assertIsNone(service.read_receipt("DEMO-A",self.r.intent))
            with self.assertRaises(Unavailable):
                service.submit(None)
            self.assertEqual(call.call_count,1)

    def test_wrong_worker_binding_denied(self):
        bad=replace(self.r,tenant="DEMO-B")
        response=sign_request({"review":asdict(bad),"key_version":1,"key":self.keys["DEMO-B"].key.hex(),
                               "issued":self.now,"deadline":self.now+20},clock=lambda:self.now)
        with patch("scripts.ci_quality_document_process.invoke",return_value=response):
            with self.assertRaises(Unavailable):
                ProcessDocumentSigner(self.keys).issue(self.r,self.now,self.now+20)

    def test_actual_worker_rejects_extra_secrets_and_expired_request(self):
        req={"review":asdict(self.r),"key_version":1,"key":self.keys["DEMO-A"].key.hex(),
             "issued":self.now,"deadline":self.now+20}
        for bad in ({**req,"password":self.passwords["DEMO-A"]},
                    {**req,"issued":self.now-40,"deadline":self.now-20}):
            with self.assertRaises(Unavailable):
                invoke("sign",bad)

    def test_environment_and_descriptors(self):
        request={"password":self.passwords["DEMO-A"]}
        with patch("subprocess.run",return_value=SimpleNamespace(returncode=0,stderr=b"",stdout=pack({"result":"denied"}))) as run:
            invoke("execute",request)
            kw=run.call_args.kwargs
            self.assertNotIn(request["password"],repr(run.call_args.args))
            self.assertNotIn(request["password"],repr(kw["env"]))
            self.assertIn(request["password"].encode(),kw["input"])
            self.assertTrue(kw["close_fds"])
            self.assertNotIn("PGPASSWORD",kw["env"])

    def test_worker_failure_is_redacted(self):
        with patch("subprocess.run",return_value=SimpleNamespace(returncode=1,stderr=b"private details",stdout=b"")):
            with self.assertRaises(Unavailable) as exc:
                invoke("read",{})
            self.assertNotIn("private",str(exc.exception))


if __name__=="__main__":
    unittest.main()
