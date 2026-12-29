import os
import re
import unittest
from unittest.mock import patch

from app.commercial_readiness import contracts, evaluate, global_contract
from app.rbac_policy import MODULES, LEGACY_ROUTES, READ_ONLY, RBAC_ROLES, allowed_actions
from app.security_boundary import LocalSecurityBoundary

HEAD = "a"*40
ARTIFACT = "b"*64
MODES = ("pilot", "mfa_pilot", "rbac_pilot", "zero_trust_pilot")


def receipt(scope, module=None, digest=None):
    item = dict(candidate_sha=HEAD, scope=scope, status="PASS", synthetic_only=True,
                artifact_sha256=ARTIFACT)
    if module is not None:
        item.update(module=module,route_digest=digest)
    return item


class AcceptanceTest(unittest.TestCase):
    def setUp(self):
        self.catalog = contracts()
        self.modules = {m:{c:receipt(s,m,k.route_digest) for c,s in k.controls} for m,k in self.catalog.items()}
        self.global_evidence = {c:receipt(s) for c,s in global_contract().items()}
        self.module = "comercial"

    def result(self):
        return evaluate(expected_sha=HEAD,module_evidence=self.modules,global_evidence=self.global_evidence)

    def blocked(self, reason):
        result=self.result()
        self.assertEqual(result.status,"BLOCKED")
        self.assertIn(reason,result.reasons)
        self.assertEqual(result.production_promotion,"BLOCKED")
        self.assertEqual(result.staging_deployment,"BLOCKED")

    def test_catalog_complete(self):
        self.assertEqual(set(self.catalog),set(MODULES))
        self.assertEqual(len(self.catalog),28)
        self.assertEqual(sum(len(k.routes) for k in self.catalog.values()),200)
        self.assertEqual({r:m for m,k in self.catalog.items() for r in k.routes},dict(LEGACY_ROUTES))
        self.assertEqual(sum(k.mode=="consultative_pilot" for k in self.catalog.values()),7)

    def test_deterministic_digest(self):
        self.assertEqual(self.catalog,contracts())
        self.assertEqual(len({k.route_digest for k in self.catalog.values()}),28)

    def test_complete_synthetic_receipts_never_deploy(self):
        result=self.result()
        self.assertEqual(result.status,"HUMAN_REVIEW_REQUIRED")
        self.assertEqual(result.modules_with_complete_evidence,28)
        self.assertEqual(result.module_controls_passed,result.module_controls_total)
        self.assertEqual(result.global_controls_passed,9)
        self.assertEqual(result.production_promotion,"BLOCKED")
        self.assertEqual(result.staging_deployment,"BLOCKED")

    def test_empty_is_blocked(self):
        result=evaluate(expected_sha=HEAD,module_evidence={},global_evidence={})
        self.assertEqual(result.status,"BLOCKED")
        self.assertEqual(result.modules_with_complete_evidence,0)
        self.assertEqual(result.module_controls_passed,0)

    def test_missing_module(self):
        del self.modules[self.module]
        self.blocked("MODULE:comercial:MISSING")

    def test_unreviewed_module(self):
        self.modules["new-module"]={}
        self.blocked("UNKNOWN_MODULE_EVIDENCE")

    def test_unreviewed_control(self):
        self.modules[self.module]["other"]=receipt("staging_synthetic")
        self.blocked("MODULE:comercial:UNKNOWN_CONTROL")

    def test_stale_candidate(self):
        self.modules[self.module]["tenant_isolation"]["candidate_sha"]="c"*40
        self.blocked("MODULE:comercial:tenant_isolation:BLOCKED")

    def test_wrong_route_digest(self):
        self.modules[self.module]["route_contract"]["route_digest"]="c"*64
        self.blocked("MODULE:comercial:route_contract:BLOCKED")

    def test_cross_module_receipt(self):
        self.modules[self.module]["role_permissions"]=self.modules["pcp"]["role_permissions"]
        self.blocked("MODULE:comercial:role_permissions:BLOCKED")

    def test_local_test_not_staging_proof(self):
        self.modules[self.module]["tenant_isolation"]["scope"]="local_synthetic"
        self.blocked("MODULE:comercial:tenant_isolation:BLOCKED")

    def test_real_data_denied(self):
        self.modules[self.module]["data_lifecycle"]["synthetic_only"]=False
        self.blocked("MODULE:comercial:data_lifecycle:BLOCKED")

    def test_boolean_status_denied(self):
        self.modules[self.module]["audit_trace"]["status"]=True
        self.blocked("MODULE:comercial:audit_trace:BLOCKED")

    def test_invalid_artifact_digest(self):
        self.modules[self.module]["audit_trace"]["artifact_sha256"]="invalid"
        self.blocked("MODULE:comercial:audit_trace:BLOCKED")

    def test_additional_receipt_field_denied(self):
        self.modules[self.module]["audit_trace"]["other"]="unreviewed"
        self.blocked("MODULE:comercial:audit_trace:BLOCKED")

    def test_missing_global_security(self):
        del self.global_evidence["security_ci_reconciled"]
        self.blocked("GLOBAL:security_ci_reconciled:BLOCKED")

    def test_global_failure(self):
        self.global_evidence["security_ci_reconciled"]["status"]="BLOCKED"
        self.blocked("GLOBAL:security_ci_reconciled:BLOCKED")

    def test_global_wrong_scope(self):
        self.global_evidence["independent_security_assessment"]["scope"]="local_synthetic"
        self.blocked("GLOBAL:independent_security_assessment:BLOCKED")

    def test_invalid_head(self):
        result=evaluate(expected_sha="short",module_evidence=self.modules,global_evidence=self.global_evidence)
        self.assertEqual(result.reasons,("CANDIDATE_SHA_INVALID",))

    def test_read_only_module_requires_no_external_effect(self):
        for m in READ_ONLY:
            self.assertIn("read_only_and_no_external_effect",dict(self.catalog[m].controls))
            self.assertNotIn("workflow_transitions",dict(self.catalog[m].controls))

    def test_role_policy_consultative_never_writes(self):
        for m in READ_ONLY:
            for role in RBAC_ROLES:
                with self.subTest(module=m,role=role):
                    self.assertFalse(allowed_actions(role,m)&{"criar","enviar","revisar"})

    def test_workflow_module_requires_approval_idempotency(self):
        for m in set(MODULES)-READ_ONLY:
            with self.subTest(module=m):
                self.assertTrue({"workflow_transitions","human_approval_boundary","idempotency_and_conflict"}<=set(dict(self.catalog[m].controls)))

    def test_unknown_role_and_module_default_deny(self):
        self.assertFalse(allowed_actions("unknown","comercial"))
        self.assertFalse(allowed_actions("administrador","unknown"))


class PilotRouteContainment(unittest.IsolatedAsyncioTestCase):
    async def test_every_legacy_route_denied_in_all_four_pilots(self):
        async def downstream(*args):
            self.fail("Unexpected application dispatch")
        async def receive():
            return {"type":"http.request","body":b"","more_body":False}
        boundary=LocalSecurityBoundary(downstream,allowed_hosts={"127.0.0.1"})
        for mode in MODES:
            with patch.dict(os.environ,{"QUALITYRPA_IDENTITY_MODE":mode}):
                for (method,template), module in LEGACY_ROUTES.items():
                    path=re.sub(r"\{[^{}]+\}","DEMO-001",template)
                    with self.subTest(mode=mode,method=method,path=template,module=module):
                        sent=[]
                        async def send(message):
                            sent.append(message)
                        await boundary({"type":"http","method":method,"path":path,"query_string":b"",
                                        "client":("127.0.0.1",50000),"headers":[(b"host",b"127.0.0.1")]},
                                       receive,send)
                        self.assertEqual(sent[0]["status"],404)
                        self.assertEqual(dict(sent[0]["headers"])[b"cache-control"],b"no-store")


if __name__=="__main__":
    unittest.main()
