from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory
import os
import sqlite3
import unittest

from scripts.ci_quality_document_recovery import tree_manifest,verify_tree,copy_verified,sqlite_snapshot


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/"source"
        self.source.mkdir()
        (self.source/"empty").mkdir()
        (self.source/"PG_VERSION").write_text("16\n")
        (self.source/"payload").write_bytes(b"synthetic")
        self.inventory=tree_manifest(self.source)

    def test_exact_copy_and_empty_directory(self):
        target=self.root/"target"
        copy_verified(self.source,target,self.inventory)
        self.assertEqual(tree_manifest(target),self.inventory)
        self.assertTrue((target/"empty").is_dir())

    def test_changed_file_denied(self):
        (self.source/"payload").write_bytes(b"tampered!")
        with self.assertRaises(RuntimeError):
            verify_tree(self.source,self.inventory)

    def test_extra_or_missing_file_denied(self):
        (self.source/"extra").write_bytes(b"extra")
        with self.assertRaises(RuntimeError):
            verify_tree(self.source,self.inventory)
        (self.source/"extra").unlink()
        (self.source/"payload").unlink()
        with self.assertRaises(RuntimeError):
            verify_tree(self.source,self.inventory)

    def test_symlink_and_hardlink_denied(self):
        link=self.source/"link"
        link.symlink_to(self.source/"payload")
        with self.assertRaises(RuntimeError):
            tree_manifest(self.source)
        link.unlink()
        os.link(self.source/"payload",link)
        with self.assertRaises(RuntimeError):
            tree_manifest(self.source)

    def test_special_file_denied(self):
        os.mkfifo(self.source/"pipe")
        with self.assertRaises(RuntimeError):
            tree_manifest(self.source)

    def test_existing_destination_refused(self):
        target=self.root/"target"
        target.mkdir()
        with self.assertRaises(RuntimeError):
            copy_verified(self.source,target,self.inventory)

    def test_sqlite_snapshot_integrity_and_independence(self):
        path=self.root/"identity.sqlite"
        target=self.root/"backup.sqlite"
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("CREATE TABLE fixture(v TEXT)")
            db.execute("INSERT INTO fixture VALUES ('before')")
        sqlite_snapshot(path,target)
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("INSERT INTO fixture VALUES ('after')")
        with closing(sqlite3.connect(target)) as db, db:
            self.assertEqual(db.execute("SELECT v FROM fixture").fetchall(),[("before",)])
            self.assertEqual(db.execute("PRAGMA integrity_check").fetchall(),[("ok",)])
        self.assertEqual(target.stat().st_mode & 0o777,0o600)
        with self.assertRaises(RuntimeError):
            sqlite_snapshot(path,target)


if __name__=="__main__":
    unittest.main()
