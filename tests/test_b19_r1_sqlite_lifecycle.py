"""Cross-platform independent snapshot and closed connection checks.
The original test for POSIX mode 0600 remains unchanged in intent.
"""
from contextlib import closing
from pathlib import Path
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from scripts.ci_quality_document_recovery import sqlite_snapshot

class SQLiteLifecycleTests(unittest.TestCase):
    def test_snapshot_copy_integrity_and_handles_closed(self):
        with TemporaryDirectory() as temp:
            path=Path(temp)/"source.sqlite"
            backup=Path(temp)/"snapshot.sqlite"
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("CREATE TABLE fixture(v TEXT)")
                db.execute("INSERT INTO fixture VALUES ('before')")
            sqlite_snapshot(path,backup)
            with closing(sqlite3.connect(path)) as db, db:
                db.execute("INSERT INTO fixture VALUES ('after')")
            with closing(sqlite3.connect(backup)) as db, db:
                self.assertEqual(db.execute("SELECT v FROM fixture").fetchall(),[("before",)])
                self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(),[("ok",)])
            with self.assertRaises(RuntimeError):
                sqlite_snapshot(path,backup)
            # Explicit removal checks Windows handles, not POSIX permission bits.
            path.unlink()
            backup.unlink()
            self.assertFalse(path.exists())
            self.assertFalse(backup.exists())
if __name__=="__main__":unittest.main()
