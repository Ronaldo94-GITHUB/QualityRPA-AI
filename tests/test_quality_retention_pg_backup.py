from dataclasses import replace
import hashlib
import json
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import Unavailable
from app.quality_retention_joint_recovery import JointEvidence
from scripts.ci_quality_document_recovery import tree_manifest
from scripts.retention_pg_backup import (create_pg_backup,write_bundle,read_bundle,restore_pg,package_tag,
                                          parse_receipt,receipt_json,_unpack)


class PGArchiveTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.source=self.root/"source"
        self.source.mkdir(mode=0o700)
        (self.source/"PG_VERSION").write_bytes(b"17\n")
        (self.source/"base").mkdir(mode=0o700)
        (self.source/"base"/"100").write_bytes(b"synthetic database page")
        (self.source/"base"/"empty").touch()
        self.backup=self.root/"backup"
        self.backup.mkdir(mode=0o700)
        self.key,self.pair=(secrets.token_bytes(32) for _ in range(2))
        self.blob,self.receipt=create_pg_backup(self.source,self.key)
        self.joint=JointEvidence("1"*64,"2"*64,self.receipt.manifest_digest,(),(),"3"*64)
        self.tag=package_tag(self.joint,self.receipt,self.pair)
        write_bundle(self.backup,self.blob,self.receipt)

    def restore(self,name="quarantine",**changes):
        args=dict(root=self.backup,destination=self.root/name,expected=self.receipt,joint=self.joint,
                  expected_package_tag=self.tag,pg_key=self.key,pair_key=self.pair)
        args.update(changes)
        return restore_pg(**args)

    def test_roundtrip_exact_manifest(self):
        self.assertEqual(self.restore(),self.receipt.manifest_digest)
        self.assertEqual(tree_manifest(self.root/"quarantine"),tree_manifest(self.source))
        self.assertEqual(read_bundle(self.backup,self.receipt.snapshot_id),(self.blob,self.receipt))
        self.assertNotIn(b"synthetic database page",self.blob)
        self.assertFalse((self.backup/"pgdata").exists())

    def test_wrong_keys_and_tag_leave_no_destination(self):
        for changes in ({"pg_key":secrets.token_bytes(32)},{"expected_package_tag":"0"*64},{"pair_key":self.key}):
            with self.subTest(changes=list(changes)),self.assertRaises(Unavailable):
                self.restore(**changes)
            self.assertFalse((self.root/"quarantine").exists())

    def test_ciphertext_tamper(self):
        path=self.backup/self.receipt.snapshot_id/"postgres.bin"
        path.write_bytes(self.blob[:-1]+bytes([self.blob[-1]^1]))
        with self.assertRaises(Unavailable):
            self.restore()
        self.assertFalse((self.root/"quarantine").exists())

    def test_package_substitution_even_same_manifest(self):
        blob,r=create_pg_backup(self.source,self.key)
        write_bundle(self.backup,blob,r)
        self.assertEqual(r.manifest_digest,self.receipt.manifest_digest)
        with self.assertRaises(Unavailable):
            self.restore(expected=r)

    def test_local_receipt_forgery(self):
        target=self.backup/self.receipt.snapshot_id
        blob=self.blob[:-1]+bytes([self.blob[-1]^1])
        fake=replace(self.receipt,ciphertext_sha256=hashlib.sha256(blob).hexdigest())
        (target/"postgres.bin").write_bytes(blob)
        (target/"receipt.json").write_text(receipt_json(fake),encoding="ascii")
        with self.assertRaises(Unavailable):
            self.restore()
        with self.assertRaises(Unavailable):
            self.restore(expected=fake,expected_package_tag=package_tag(self.joint,fake,self.pair))

    def test_no_overwrite(self):
        dest=self.root/"quarantine"
        dest.mkdir(mode=0o700)
        (dest/"keep").write_text("keep")
        with self.assertRaises(Unavailable):
            self.restore()
        self.assertEqual((dest/"keep").read_text(),"keep")

    def test_running_source_and_symlink_denied(self):
        p=self.source/"postmaster.pid"
        p.touch()
        with self.assertRaises(Unavailable):
            create_pg_backup(self.source,self.key)
        p.unlink()
        (self.source/"bad").symlink_to(self.source/"PG_VERSION")
        with self.assertRaises(Unavailable):
            create_pg_backup(self.source,self.key)

    def test_archive_path_traversal_rejected(self):
        raw=json.dumps({"../escape":["file",0,hashlib.sha256(b"").hexdigest()],
                        "PG_VERSION":["file",0,hashlib.sha256(b"").hexdigest()]},sort_keys=True,separators=(",",":")).encode("ascii")
        archive=len(raw).to_bytes(4,"big")+raw
        with self.assertRaises(Unavailable):
            _unpack(archive,hashlib.sha256(raw).hexdigest())

    def test_archive_trailing_data_denied(self):
        empty=hashlib.sha256(b"").hexdigest()
        raw=json.dumps({"PG_VERSION":["file",0,empty]},sort_keys=True,separators=(",",":")).encode("ascii")
        archive=len(raw).to_bytes(4,"big")+raw+b"extra"
        with self.assertRaises(Unavailable):
            _unpack(archive,hashlib.sha256(raw).hexdigest())

    def test_strict_receipt(self):
        text=receipt_json(self.receipt)
        self.assertEqual(parse_receipt(text),self.receipt)
        for raw in ("{}",text.replace('"version":','"version":1,"version":',1)):
            with self.assertRaises(Unavailable):
                parse_receipt(raw)

    def test_incomplete_bundle_denied(self):
        (self.backup/self.receipt.snapshot_id/"receipt.json").unlink()
        with self.assertRaises(Unavailable):
            self.restore()
