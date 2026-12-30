from pathlib import Path
import secrets
from types import SimpleNamespace
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from scripts.ci_postgres_rls import RUNTIME,BOOTSTRAP
from scripts.ci_quality_scoped_roles import READERS,ScopedSocket,ScopedReceiptReader


class ScopedTests(unittest.TestCase):
    def setUp(self):
        self.writer_keys={r:secrets.token_urlsafe(32) for r in RUNTIME[:2]}
        self.reader_keys={r:secrets.token_urlsafe(32) for r in READERS}
        self.writer=ScopedSocket(Path("/synthetic/bin"),Path("/synthetic/socket"),"execute",self.writer_keys)
        self.reader=ScopedSocket(Path("/synthetic/bin"),Path("/synthetic/socket"),"read",self.reader_keys)

    def test_mixed_credentials_rejected(self):
        with self.assertRaises(Unavailable):
            ScopedSocket("/synthetic/bin","/synthetic/socket","read",{**self.reader_keys,**self.writer_keys})
        with self.assertRaises(Unavailable):
            ScopedSocket("/synthetic/bin","/synthetic/socket","execute",{**self.writer_keys,BOOTSTRAP:secrets.token_urlsafe(32)})

    def test_wrong_role_never_spawns(self):
        with patch("subprocess.run") as run:
            with self.assertRaises(Unavailable):
                self.writer.sql(READERS[0],"SELECT 1;")
            with self.assertRaises(Unavailable):
                self.reader.sql(BOOTSTRAP,"SELECT 1;")
            run.assert_not_called()

    def test_one_credential_per_psql(self):
        with patch("subprocess.run",return_value=SimpleNamespace(returncode=0,stdout="ok\n",stderr="")) as run:
            self.assertEqual(self.writer.sql(RUNTIME[0],"SELECT 1;"),["ok"])
            call=run.call_args
            self.assertEqual(call.kwargs["env"]["PGPASSWORD"],self.writer_keys[RUNTIME[0]])
            self.assertNotIn(self.reader_keys[READERS[0]],repr(call))
            self.assertNotIn(self.writer_keys[RUNTIME[1]],repr(call))
            self.assertNotIn("PGHOST",call.kwargs["env"])

    def test_redaction(self):
        for key in [*self.reader_keys.values(),*self.writer_keys.values()]:
            self.assertNotIn(key,repr(self.reader))
            self.assertNotIn(key,repr(self.writer))

    def test_receipt_reader_read_only_exact_function(self):
        class Client:
            def sql(inner,role,sql):
                inner.role,inner.query=role,sql
                return [role+":on:on:DEMO-A"]
        c=Client()
        r=ScopedReceiptReader(c)
        i=secrets.token_hex(16)
        self.assertIsNone(r.read_receipt("DEMO-A",i))
        self.assertEqual(c.role,READERS[0])
        self.assertIn("REPEATABLE READ READ ONLY",c.query)
        self.assertIn("qrp_transition.read_exact_receipt('"+i+"')",c.query)
        self.assertNotIn("FROM qrp_transition.approvals",c.query)
        with self.assertRaises(Unavailable):
            r.read_receipt("DEMO-A","invalid")

    def test_unauthorized_snapshot_not_absence(self):
        class Client:
            def sql(inner,role,sql):
                return [role+":on:on:denied"]
        with self.assertRaises(Unavailable):
            ScopedReceiptReader(Client()).read_receipt("DEMO-A",secrets.token_hex(16))


if __name__=="__main__":
    unittest.main()
