from datetime import date
import unittest

from app.identity import Unavailable
from scripts.ci_quality_family_receipts import C2,parse_receipt,receipt_statement


class FamilyReaderTests(unittest.TestCase):
    def setUp(self):
        self.tenant="DEMO-A"
        self.intent="1"*32
        self.preflight="qrp_receipt_a:on:on:DEMO-A"
        self.parts=[self.tenant,"DEMO-R-"+"2"*32,"doc-approve","1",self.intent,
                    "3"*32,"4"*64,"DEMO-AUTHOR","DEMO-REVIEWER","DEMO-D-"+"5"*32,
                    "2","vigente","2","DEMO-R-"+"6"*32,"2026-12-30","1","7"*64]

    def parse(self,parts):
        return parse_receipt([self.preflight,"|".join(parts)],self.tenant,self.intent)

    def test_exact_receipt(self):
        r=self.parse(self.parts)
        self.assertEqual((r.review.tenant,r.review.intent,r.decision_date,r.revision),
                         (self.tenant,self.intent,date(2026,12,30),2))
        self.assertEqual(r.replaced_record,self.parts[13])

    def test_absence_requires_correct_preflight(self):
        self.assertIsNone(parse_receipt([self.preflight],self.tenant,self.intent))
        for rows in ([],["qrp_receipt_a:on:on:denied"],["qrp_receipt_b:on:on:DEMO-A"],
                     ["qrp_receipt_a:off:on:DEMO-A"],["qrp_receipt_a:on:off:DEMO-A"]):
            with self.subTest(rows=rows),self.assertRaises(Unavailable):
                parse_receipt(rows,self.tenant,self.intent)

    def test_malformed_receipt_fails_closed(self):
        for index,value in ((0,"DEMO-B"),(4,"8"*32),(3,"01"),(10,"0"),(12,"3"),(14,"20261230"),
                            (15,"0"),(16,"not-hex"),(11,"obsoleta"),(13,self.parts[1])):
            edited=self.parts.copy()
            edited[index]=value
            with self.subTest(index=index),self.assertRaises(Unavailable):
                self.parse(edited)

    def test_query_only_closed_identifiers(self):
        sql=receipt_statement(self.tenant,self.intent)
        self.assertIn("REPEATABLE READ READ ONLY",sql)
        self.assertIn("qrp_doc33.read_signed_receipt",sql)
        self.assertNotIn("apply_signed_candidate",sql)
        for tenant,intent in (("REAL-A",self.intent),(self.tenant,"invalid")):
            with self.assertRaises(Unavailable):
                receipt_statement(tenant,intent)

    def test_sql_restricted_reader_contract(self):
        sql=C2.read_text()
        for marker in ("ind33c2_disposable","authorized_receipt_tenant()",
                       "JOIN qrp_doc33.signed_receipts","SECURITY DEFINER",
                       "TO qrp_receipt_a,qrp_receipt_b","REVOKE ALL ON ALL TABLES"):
            with self.subTest(marker=marker):
                self.assertIn(marker,sql)
        self.assertNotIn("secret_key",sql)
        self.assertNotIn("GRANT INSERT",sql)


if __name__=="__main__":
    unittest.main()
