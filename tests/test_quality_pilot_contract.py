import unittest
from dataclasses import replace
from unittest.mock import patch

from app import quality_pilot_contract as pilot
from app.rbac_policy import LEGACY_ROUTES, RBAC_ROLES, allowed_actions


class QualityPilotContractTests(unittest.TestCase):
    def test_exact_route_coverage(self):
        expected = {k: v for k, v in LEGACY_ROUTES.items() if v in pilot.MODULES_IN_SCOPE}
        found = {(r.method, r.path): r.module for r in pilot.catalog()}
        self.assertEqual(found, expected)
        self.assertEqual(len(found), 22)
        self.assertEqual(len(pilot.catalog()), 29)

    def test_unique_operation_keys(self):
        rows = pilot.catalog()
        self.assertEqual(len({(r.method, r.path, r.command) for r in rows}), len(rows))

    def test_new_read_route_requires_review(self):
        routes = dict(LEGACY_ROUTES)
        routes[("GET", "/api/v3/nc/new")] = "nao-conformidades"
        with patch.object(pilot, "LEGACY_ROUTES", routes), self.assertRaisesRegex(RuntimeError, "DRIFT"):
            pilot.catalog()

    def test_missing_route_blocks(self):
        routes = dict(LEGACY_ROUTES)
        del routes[("POST", "/api/v3/nc")]
        with patch.object(pilot, "LEGACY_ROUTES", routes), self.assertRaisesRegex(RuntimeError, "DRIFT"):
            pilot.catalog()

    def test_outside_routes_rejected(self):
        for method, path in [("GET", "/api/v3/estoque/materiais"), ("DELETE", "/api/v3/nc"), ("get", "/api/v3/nc"), ("GET", "/api/v3/nc/")]:
            with self.subTest(method=method, path=path), self.assertRaises(ValueError):
                pilot.lookup(method, path)

    def test_no_default_command_for_mixed_route(self):
        for command in (None, "", "unknown", "aprovar"):
            with self.subTest(command=command), self.assertRaises(ValueError):
                pilot.lookup("POST", "/api/v3/nc/transicoes", command)

    def test_fixed_routes_reject_commands(self):
        with self.assertRaises(ValueError):
            pilot.lookup("POST", "/api/v3/nc", "cancelar")

    def test_all_requirements_and_role_matrix(self):
        for r in pilot.catalog():
            self.assertTrue(set(pilot.COMMON) <= set(r.requirements))
            for role in RBAC_ROLES:
                with self.subTest(route=r.path, command=r.command, role=role):
                    self.assertEqual(role in pilot.role_candidates(r), r.action in allowed_actions(role, r.module))

    def test_reads_minimized(self):
        reads = [r for r in pilot.catalog() if r.method == "GET"]
        self.assertEqual(len(reads), 12)
        for r in reads:
            self.assertEqual(r.action, "ler")
            self.assertTrue(set(pilot.READ) <= set(r.requirements))
            self.assertFalse(r.states)

    def test_writes_require_idempotency_and_atomic_audit(self):
        writes = [r for r in pilot.catalog() if r.method == "POST"]
        self.assertEqual(len(writes), 17)
        for r in writes:
            self.assertTrue(set(pilot.WRITE) <= set(r.requirements))
            self.assertTrue(r.states)
            self.assertNotIn("administrador", pilot.role_candidates(r))
            self.assertNotIn("auditor", pilot.role_candidates(r))
            self.assertNotIn("leitor", pilot.role_candidates(r))

    def test_nc_separation_of_duties(self):
        p = "/api/v3/nc/transicoes"
        approve = pilot.lookup("POST", p, "aprovar_plano")
        submit = pilot.lookup("POST", p, "enviar_verificacao")
        verify = pilot.lookup("POST", p, "verificar")
        self.assertEqual(pilot.role_candidates(approve), ("gestor",))
        self.assertEqual(pilot.role_candidates(submit), ("analista", "operador"))
        self.assertEqual(pilot.role_candidates(verify), ("gestor",))
        self.assertIn("verifier_not_plan_approver", verify.requirements)
        self.assertIn("exact_ppm_comparison", verify.requirements)
        self.assertNotIn("encerrada", verify.states)

    def test_review_requires_human_and_independence(self):
        for r in pilot.catalog():
            if r.action == "revisar":
                self.assertTupleEqual(pilot.role_candidates(r), ("gestor",))
                self.assertTrue(set(pilot.REVIEW) <= set(r.requirements))

    def test_audit_and_nc_link_same_tenant(self):
        r = pilot.lookup("POST", "/api/v3/sgq/auditorias/inspecoes")
        self.assertEqual(pilot.role_candidates(r), ("analista",))
        self.assertIn("nc_reference_same_tenant", r.requirements)
        self.assertIn("assigned_auditor", r.requirements)

    def test_cancellation_requires_review(self):
        for path in ("/api/v3/nc/transicoes", "/api/v3/sgq/auditorias/decisoes"):
            r = pilot.lookup("POST", path, "cancelar")
            self.assertEqual(r.action, "revisar")
            self.assertIn("cancellation_evidence", r.requirements)

    def test_modified_contract_not_recognized(self):
        r = pilot.lookup("POST", "/api/v3/nc/transicoes", "verificar")
        with self.assertRaises(ValueError):
            pilot.role_candidates(replace(r, action="ler"))

    def test_deterministic_summary_never_grants(self):
        s = pilot.summary()
        self.assertEqual(s, pilot.summary())
        self.assertEqual(len(s["contract_sha256"]), 64)
        self.assertEqual(s["modules"], 2)
        self.assertEqual(s["operations"], 29)
        self.assertEqual(s["review_operations"], 9)
        self.assertEqual(s["status"], "DESIGN_ONLY")
        self.assertEqual(s["runtime_authorization"], "NOT_IMPLEMENTED")
        self.assertEqual(s["staging_deployment"], "BLOCKED")
        self.assertEqual(s["production_promotion"], "BLOCKED")
