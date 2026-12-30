"""Offline checks of the deliberately bounded synthetic lab helpers."""
import unittest

from scripts.ci_quality_document_families import B1, MIGRATIONS, create, decide, day, ident, tx


class FamilyLabTests(unittest.TestCase):
    def test_transaction_scope(self):
        self.assertTrue(tx("DEMO-A", "SELECT 1").endswith("COMMIT;"))
        self.assertTrue(tx("DEMO-B", "SELECT 1", True).endswith("ROLLBACK;"))
        with self.assertRaises(ValueError):
            tx("tenant-real", "SELECT 1")

    def test_fixture_identifiers(self):
        self.assertEqual(ident("R", 1), "DEMO-R-" + "0" * 31 + "1")
        for value in ("1", True, -1, 2**128):
            with self.subTest(value=value), self.assertRaises(ValueError):
                ident("D", value)

    def test_closed_fixture_dates(self):
        self.assertEqual(day(31), "2026-12-31")
        for value in (0, 32, "1", True):
            with self.subTest(value=value), self.assertRaises(ValueError):
                day(value)

    def test_create_rejects_untrusted_metadata(self):
        with self.assertRaises(ValueError):
            create(1, 1, sector="external")
        with self.assertRaises(ValueError):
            create(1, 1, typ="external")

    def test_decision_rejects_untrusted_inputs(self):
        with self.assertRaises(ValueError):
            decide(1, 1, "delete", 1, 2)
        with self.assertRaises(ValueError):
            decide(1, 1, "doc-approve", True, 2)
        with self.assertRaises(ValueError):
            decide(1, 1, "doc-approve", 1, 2, reviewer="external")

    def test_migration_order_and_permissions_contract(self):
        self.assertEqual(MIGRATIONS[-1], ("ind33b", B1))
        sql = B1.read_text()
        for marker in ("inet_server_addr() IS NOT NULL", "ind33b_disposable",
                       "FOR SHARE", "FOR UPDATE", "CREATE UNIQUE INDEX one_current",
                       "CREATE UNIQUE INDEX one_draft", "FORCE ROW LEVEL SECURITY",
                       "SESSION_USER='qrp_bootstrap'", "authorized_receipt_tenant()",
                       "REVOKE ALL ON ALL TABLES IN SCHEMA qrp_doc33"):
            with self.subTest(marker=marker):
                self.assertIn(marker, sql)
        self.assertNotIn("GRANT EXECUTE ON FUNCTION qrp_doc33.decide_fixture_revision", sql)


if __name__ == "__main__":
    unittest.main()
