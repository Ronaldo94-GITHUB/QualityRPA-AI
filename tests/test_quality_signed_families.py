from dataclasses import replace
import secrets
import unittest

from app.identity import Forbidden
from app.quality_document_lifecycle import Review
from app.quality_document_proof import DocumentSigner
from app.quality_versioned_proof import KeyVersion
from scripts.ci_quality_signed_families import B2,arguments,statement


class SignedFamiliesContractTests(unittest.TestCase):
    def setUp(self):
        signer=DocumentSigner({t:KeyVersion(1,secrets.token_bytes(32)) for t in ("DEMO-A","DEMO-B")})
        review=Review("DEMO-A","DEMO-R-"+"1"*32,"doc-approve",1,"2"*32,"3"*32,"4"*64,
                      "DEMO-AUTHOR","DEMO-REVIEWER","accepted")
        self.proof=signer.issue(review,1800000000,1800000020)

    def test_closed_statement(self):
        self.assertEqual(statement(self.proof),"SELECT qrp_doc33.apply_signed_candidate("+arguments(self.proof)+",'"+self.proof.mac+"')")
        self.assertNotIn("approve_versioned_document",statement(self.proof))

    def test_invalid_bindings_never_serialized(self):
        for value in (replace(self.proof,mac="not-valid"),replace(self.proof,key_version=True),
                      replace(self.proof,review=replace(self.proof.review,requester="DEMO-invalid")),
                      replace(self.proof,review=replace(self.proof.review,operation="doc-obsolete"))):
            with self.subTest(value=repr(value)),self.assertRaises(Forbidden):
                statement(value)

    def test_sql_guard_and_scope_contract(self):
        sql=B2.read_text()
        for marker in ("ind33b2b_disposable","inet_server_addr() IS NOT NULL","authorized_tenant()",
                       "db_login=SESSION_USER FOR UPDATE","key_state='active'","qrp_crypto.hmac",
                       "epoch_now>=p_expires","r.author_id<>p_author","FORCE ROW LEVEL SECURITY",
                       "REVOKE ALL ON ALL TABLES IN SCHEMA qrp_doc33"):
            with self.subTest(marker=marker):
                self.assertIn(marker,sql)
        self.assertNotIn("GRANT EXECUTE ON FUNCTION qrp_doc33.rotate_key",sql)
        self.assertNotIn("GRANT EXECUTE ON FUNCTION qrp_doc33.create_fixture_revision",sql)

    def test_candidate_domain_separated(self):
        self.assertIn("QualityRPA/IND33-B2A/document-proof-candidate/v1",B2.read_text())
        self.assertNotIn("QualityRPA/IND32-D3/document-approve/v1",B2.read_text())


if __name__=="__main__":
    unittest.main()
