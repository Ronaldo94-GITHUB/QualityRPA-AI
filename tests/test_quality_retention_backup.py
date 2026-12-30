import base64
from dataclasses import replace
from datetime import date
import hashlib
import os
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.identity_mfa import STEP, totp_at
from app.quality_document_retention import Policy, Revision
from app.quality_retention_review import Inventory, RetentionReviewStore, initialize_retention_review
from app.quality_retention_recovery import capture, seal
from app.quality_retention_backup import create_backup, write_bundle, read_bundle, recover_bundle, parse_receipt, receipt_json
from app.secret_vault import KeyRing, key_id


class Reader:
    def read(self,t):
        r=Revision(t,"DEMO-D-"+"1"*32,1,"DEMO-R-"+"1"*32,"DEMO-AUTHOR","DEMO-C-"+"1"*32,
                   date(2025,1,1),date(2025,1,2),"rejeitada",2,"clear")
        return Inventory(Policy(t,1,30,60,90),(r,),((r.record,1),),True)


class EncryptedRetentionBackupTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temp=TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.root=Path(temp.name)
        cls.source=cls.root/"source.sqlite"
        mfa,cls.audit,vault,cls.evidence_key,cls.backup_key=(secrets.token_bytes(32) for _ in range(5))
        ring=KeyRing([vault])
        anchor=initialize_retention_review(cls.source,mfa,ring,key_id(vault),cls.audit)
        now=1800000000
        store=RetentionReviewStore(cls.source,mfa,ring,cls.audit,anchor,reader=Reader(),clock=lambda:now)
        store.register_tenant("DEMO-A")
        def account(name,role):
            nonlocal now
            password=secrets.token_urlsafe(32)
            e=store.provision("DEMO-A",name,role,password,("auditorias-qualidade",))
            seed=base64.b32decode(e.manual_seed)
            store.activate("DEMO-A",name,password,totp_at(seed,now//STEP))
            now+=STEP
            return store.login("DEMO-A",name,password,totp_at(seed,now//STEP)),seed
        author,_=account("DEMO-AUTHOR","analista")
        reviewer,seed=account("DEMO-REVIEWER","gestor")
        req=store.request_retention(author)
        store.inspect_retention(reviewer,req["intent"])
        cls.cutoff=capture(cls.source,cls.audit,store.checkpoint)
        before=hashlib.sha256(cls.source.read_bytes()).hexdigest()
        cls.blob,cls.receipt=create_backup(cls.source,cls.cutoff.checkpoint,cls.audit,cls.backup_key)
        cls.source_unchanged=before==hashlib.sha256(cls.source.read_bytes()).hexdigest()
        now+=STEP
        store.decide_retention(reviewer,req["intent"],req["digest"],"accepted",True,totp_at(seed,now//STEP))
        cls.latest=capture(cls.source,cls.audit,store.checkpoint,prior=cls.cutoff.checkpoint)
        cls.evidence=seal(cls.cutoff,cls.latest,cls.evidence_key)
        cls.intent=req["intent"]

    def setUp(self):
        tmp=TemporaryDirectory(dir=self.root)
        self.addCleanup(tmp.cleanup)
        self.bundle_root=Path(tmp.name)
        self.sid=write_bundle(self.bundle_root,self.blob,self.receipt)

    def recover(self,*,receipt=None,tag=None,key=None):
        return recover_bundle(self.bundle_root,self.sid,receipt or self.receipt,self.evidence,
                              tag or self.evidence.tag,self.audit,self.evidence_key,self.backup_key if key is None else key)

    def test_real_encrypted_backup_restore_and_quarantine(self):
        self.assertTrue(self.source_unchanged)
        self.assertEqual(read_bundle(self.bundle_root,self.sid),(self.blob,self.receipt))
        before=hashlib.sha256(self.source.read_bytes()).hexdigest()
        r=self.recover()
        self.assertEqual(before,hashlib.sha256(self.source.read_bytes()).hexdigest())
        self.assertEqual(r["rows"],(("DEMO-A",self.intent,"decision_after_cutoff_missing"),))
        self.assertTrue(r["quarantine_removed"] and r["manual_review_required"])
        self.assertFalse(any(r[k] for k in ("runtime_started","session_reactivation","approval_reactivation","disposal_authorized","automatic_replay","production")))
        self.assertNotIn(b"SQLite format 3",self.blob)
        self.assertNotIn(b"DEMO-AUTHOR",self.blob)

    def test_wrong_key_and_external_tag(self):
        with self.assertRaises(Unavailable):
            self.recover(key=secrets.token_bytes(32))
        with self.assertRaises(Unavailable):
            self.recover(tag="0"*64)

    def test_key_separation(self):
        with self.assertRaises(Unavailable):
            create_backup(self.source,self.latest.checkpoint,self.audit,self.audit)
        with self.assertRaises(Unavailable):
            self.recover(key=self.evidence_key)

    def test_stale_anchor_denied(self):
        with self.assertRaises(Unavailable):
            create_backup(self.source,self.cutoff.checkpoint,self.audit,self.backup_key)

    def test_ciphertext_tamper(self):
        target=self.bundle_root/self.sid/"snapshot.bin"
        target.write_bytes(self.blob[:-1]+bytes([self.blob[-1]^1]))
        with self.assertRaises(Unavailable):
            self.recover()

    def test_forged_local_receipt_and_ciphertext(self):
        target=self.bundle_root/self.sid
        blob=self.blob[:-1]+bytes([self.blob[-1]^1])
        fake=replace(self.receipt,ciphertext_sha256=hashlib.sha256(blob).hexdigest())
        (target/"snapshot.bin").write_bytes(blob)
        (target/"receipt.json").write_text(receipt_json(fake),encoding="ascii")
        with self.assertRaises(Unavailable):
            self.recover()
        # Even if an operator accidentally trusts the altered receipt, AEAD rejects.
        with self.assertRaises(Unavailable):
            self.recover(receipt=fake)

    def test_no_overwrite_or_partial_bundle(self):
        with self.assertRaises(Unavailable):
            write_bundle(self.bundle_root,self.blob,self.receipt)
        (self.bundle_root/self.sid/"receipt.json").unlink()
        with self.assertRaises(Unavailable):
            self.recover()

    def test_strict_receipt_parser(self):
        text=receipt_json(self.receipt)
        self.assertEqual(parse_receipt(text),self.receipt)
        for raw in ("{}",text.replace('"version":','"version":1,"version":',1),text.replace('"version":1','"version":true')):
            with self.subTest(raw="invalid"),self.assertRaises(Unavailable):
                parse_receipt(raw)

    def test_quarantine_cleanup_on_reconciliation_failure(self):
        seen=[]
        def fail(path,*args):
            seen.append(Path(path))
            self.assertTrue(Path(path).is_file())
            raise Unavailable()
        with patch("app.quality_retention_backup.reconcile",side_effect=fail):
            with self.assertRaises(Unavailable):
                self.recover()
        self.assertEqual(len(seen),1)
        self.assertFalse(seen[0].parent.exists())

    def test_new_nonce_and_snapshot_id(self):
        a,ra=create_backup(self.source,self.latest.checkpoint,self.audit,self.backup_key)
        b,rb=create_backup(self.source,self.latest.checkpoint,self.audit,self.backup_key)
        self.assertNotEqual(ra.snapshot_id,rb.snapshot_id)
        self.assertNotEqual(a,b)

    @unittest.skipIf(os.name=="nt","POSIX private file modes")
    def test_private_permissions(self):
        target=self.bundle_root/self.sid/"snapshot.bin"
        target.chmod(0o644)
        with self.assertRaises(Unavailable):
            self.recover()

    @unittest.skipIf(os.name=="nt","Symlink check on Linux")
    def test_symlink_bundle_denied(self):
        bundle=self.bundle_root/self.sid
        target=self.bundle_root/"redirected"
        bundle.rename(target)
        bundle.symlink_to(target,target_is_directory=True)
        with self.assertRaises(Unavailable):
            self.recover()

    def test_receipt_substitution_denied(self):
        other_blob,other_receipt=create_backup(self.source,self.latest.checkpoint,self.audit,self.backup_key)
        write_bundle(self.bundle_root,other_blob,other_receipt)
        with self.assertRaises(Unavailable):
            recover_bundle(self.bundle_root,other_receipt.snapshot_id,other_receipt,self.evidence,
                           self.evidence.tag,self.audit,self.evidence_key,self.backup_key)

    def test_invalid_evidence_rejected_before_decryption(self):
        with patch("app.quality_retention_backup._cipher") as cipher:
            with self.assertRaises(Unavailable):
                self.recover(tag="0"*64)
            cipher.assert_not_called()
