"""Offline plan checks; actual SQL validation requires the private PG lab."""
import unittest
from scripts import ci_quality_storage as storage


class Capture:
    def __init__(self):
        self.rows = []

    def check(self, label, role, sql, **kwargs):
        self.rows.append((label, role, sql, kwargs))


class StoragePlanTest(unittest.TestCase):
    def setUp(self):
        self.capture = Capture()
        storage.tests(self.capture)
        self.rows = {x[0]: x for x in self.capture.rows}
        self.migration = storage.MIGRATION.read_text(encoding="utf-8")

    def test_unique_labels(self):
        self.assertEqual(len(self.rows), len(self.capture.rows))
        self.assertEqual(len(self.rows), 43)

    def test_only_reviewed_synthetic_logins(self):
        self.assertLessEqual({r[1] for r in self.rows.values()}, {storage.BOOTSTRAP, *storage.RUNTIME})

    def test_disposable_guard(self):
        for marker in ("qualityrpa_ind25", "qrp_bootstrap", "inet_server_addr() IS NOT NULL", "qualityrpa.ind32b_disposable", "RAISE EXCEPTION"):
            self.assertIn(marker, self.migration)

    def test_all_tables_force_rls(self):
        for table in ("records", "audit_links", "events"):
            self.assertIn(f"ALTER TABLE qrp_quality.{table} FORCE ROW LEVEL SECURITY", self.migration)
            self.assertIn(f"ALTER TABLE qrp_quality.{table} ENABLE ROW LEVEL SECURITY", self.migration)

    def test_conflict_and_rollback_cases(self):
        for name in ("Q32_DUPLICATE_OPERATION_ATOMIC", "Q32_DUPLICATE_OP_LINK_ATOMIC"):
            self.assertEqual(self.rows[name][3]["error"], "23505")
        for name in ("Q32_ROLLBACK_RECORD_AND_EVENT", "Q32_ROLLBACK_LINK_AND_EVENT", "Q32_NO_PARTIAL_AFTER_CONFLICT"):
            self.assertEqual(self.rows[name][3]["expected"], ["4", "2", "6"])

    def test_rejected_cross_scope_and_direct_event_mutation(self):
        self.assertEqual(self.rows["Q32_CROSS_TENANT_COMPOSITE_FK"][3]["error"], "23503")
        for operation in ("INSERT", "UPDATE", "DELETE"):
            self.assertEqual(self.rows[f"Q32_EVENT_{operation}_DENIED"][3]["error"], "42501")

    def test_no_runtime_mutation_grant(self):
        self.assertNotIn("GRANT UPDATE", self.migration)
        self.assertNotIn("GRANT DELETE", self.migration)
        self.assertNotIn("GRANT INSERT ON qrp_quality.events", self.migration)
        self.assertIn("PRIMARY KEY (tenant_id,operation_id)", self.migration)

    def test_read_denies_missing_forged_or_suspended_context(self):
        for name in ("Q32_NO_CONTEXT", "Q32_EMPTY_CONTEXT", "Q32_FORGED_CONTEXT", "Q32_UNMAPPED_LOGIN", "Q32_SUSPENDED_READ"):
            self.assertEqual(self.rows[name][3]["expected"], ["0", "0", "0"])
