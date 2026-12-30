from dataclasses import asdict,replace
from datetime import date
import secrets
import unittest
from unittest.mock import patch

from app.identity import Forbidden,Unavailable
from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner,validate_issued
from app.quality_document_reconciliation import FamilyReceipt
from app.quality_versioned_proof import KeyVersion
from scripts.ci_quality_document_process import (ProcessDocumentService,proof,receipt_data,receipt_from_data,sign_request)
from scripts.ci_quality_process_boundary import LIMIT,unpack


class DocumentAdversarialTests(unittest.TestCase):
    def setUp(self):
        self.keys={t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")}
        self.r=Review("DEMO-A","DEMO-R-"+"1"*32,"doc-approve",1,"2"*32,"3"*32,"4"*64,
                      "DEMO-AUTHOR","DEMO-REVIEWER","accepted")
        self.now=1800000000
        self.p=DocumentSigner(self.keys).issue(self.r,self.now,self.now+20)

    def test_duplicate_nested_fields_and_nonfinite_denied(self):
        for raw in (b'{"review":{"tenant":"DEMO-A","tenant":"DEMO-B"}}',
                    b'{"version":Infinity}',b'{"issued":NaN}',b" "*(LIMIT+1),b"\xff"):
            with self.subTest(raw=raw[:30]),self.assertRaises(Unavailable):
                unpack(raw)

    def test_closed_proof_schema(self):
        data=asdict(self.p)
        for candidate in ({**data,"password":"synthetic"}, {**data,"key_version":True},
                          {**data,"issued":"1800000000"}, {**data,"expires":self.now+21},
                          {**data,"review":{**data["review"],"human_decision":"rejected"}},
                          {**data,"review":{**data["review"],"role":"gestor"}}):
            with self.assertRaises((Unavailable,Forbidden)):
                proof(candidate)

    def test_issuer_response_exact_review_and_deadline(self):
        for p in (replace(self.p,review=replace(self.r,operation="doc-reject")),
                  replace(self.p,expires=self.now+19),replace(self.p,issued=self.now-1),
                  replace(self.p,key_version=True),replace(self.p,mac="invalid")):
            with self.assertRaises(Unavailable):
                validate_issued(p,self.r,self.now,self.now+20)

    def test_worker_time_bounds(self):
        req={"review":asdict(self.r),"key_version":1,"key":self.keys["DEMO-A"].key.hex(),
             "issued":self.now,"deadline":self.now+20}
        for t in (self.now-1,self.now+20,self.now+60):
            with self.assertRaises(Unavailable):
                sign_request(req,clock=lambda:t)

    def test_receipt_response_wrong_tenant_and_intent_denied(self):
        r=FamilyReceipt(self.r,"DEMO-D-"+"5"*32,1,"vigente",2,None,date(2026,12,30),1,"6"*64)
        original=receipt_data(r)
        for mutated in ({**original,"review":{**original["review"],"tenant":"DEMO-B"}},
                        {**original,"review":{**original["review"],"intent":"7"*32}},
                        {**original,"to_version":True},{**original,"decision_date":"20261230"},
                        {**original,"unexpected":"synthetic"}):
            with self.assertRaises(Unavailable):
                receipt_from_data(mutated,"DEMO-A",self.r.intent)

    def test_worker_unknown_result_denied(self):
        service=ProcessDocumentService("/synthetic/bin","/synthetic/socket","execute",
                    {t:secrets.token_urlsafe(32) for t in self.keys})
        for response in ({"result":"unknown"},{"result":True},{"result":"committed","extra":"synthetic"}):
            with patch("scripts.ci_quality_document_process.invoke",return_value=response):
                with self.assertRaises(Unavailable):
                    service.submit(self.p)


if __name__=="__main__":
    unittest.main()
