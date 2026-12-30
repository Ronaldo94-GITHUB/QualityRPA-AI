from dataclasses import replace,asdict
import hashlib
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
import unittest

from app.identity import Unavailable
from app.quality_recovery_key_lifecycle import (PURPOSES,CUSTODIANS,initialize,rotate,revoke,verify_registry,
                                                bind_backup,approve,resolve_recovery,fingerprint,registry_json,parse_registry)
from app.quality_retention_joint_recovery import JointEvidence
from scripts.retention_pg_backup import create_pg_backup,write_bundle,restore_pg,package_tag,receipt_json


class KeyLifecycleTests(unittest.TestCase):
    def setUp(self):
        self.ctrl=secrets.token_bytes(32)
        self.custody={r:secrets.token_bytes(32) for r in CUSTODIANS}
        self.keys={p:secrets.token_bytes(32) for p in PURPOSES}
        self.material={(p,1):k for p,k in self.keys.items()}
        self.registry=initialize(self.keys,100,200,500,self.ctrl)
        self.backup_digest="1"*64
        self.binding=bind_backup(self.registry,self.registry.tag,self.ctrl,self.backup_digest,110)

    def approvals(self,reg=None,binding=None,now=150):
        reg=reg or self.registry
        binding=binding or self.binding
        return tuple(approve(r,self.custody[r],reg.tag,binding.tag,now) for r in CUSTODIANS)

    def recover(self,reg=None,now=150,**changes):
        reg=reg or self.registry
        args=dict(registry=reg,expected_registry_tag=reg.tag,registry_key=self.ctrl,binding=self.binding,
                  expected_binding_tag=self.binding.tag,approvals=self.approvals(reg,now=now),
                  custodian_keys=self.custody,material=self.material,now=now,observed_backup_digest=self.backup_digest)
        args.update(changes)
        return resolve_recovery(**args)

    def test_versions_and_redaction(self):
        verify_registry(self.registry,self.ctrl,self.registry.tag)
        found=self.recover()
        for p in PURPOSES:
            self.assertEqual(found.get(p),self.keys[p])
            self.assertNotIn(self.keys[p].hex(),repr(found))
            self.assertNotIn(self.keys[p].hex(),str(asdict(self.registry)))

    def test_rotate_historical_recovery_and_new_binding(self):
        rotated=rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",secrets.token_bytes(32),120,250,550)
        self.assertEqual(rotated.prior_tag,self.registry.tag)
        self.assertEqual(self.recover(rotated).get("pg-backup"),self.keys["pg-backup"])
        fresh=bind_backup(rotated,rotated.tag,self.ctrl,"2"*64,140)
        ref=next(r for r in fresh.refs if r[0]=="pg-backup")
        self.assertEqual(ref[1],2)

    def test_revocation_does_not_reactivate(self):
        rotated=rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",secrets.token_bytes(32),120,250,550)
        revoked=revoke(rotated,rotated.tag,self.ctrl,"pg-backup",1,130)
        with self.assertRaises(Unavailable):
            self.recover(revoked)
        with self.assertRaises(Unavailable):
            revoke(revoked,revoked.tag,self.ctrl,"pg-backup",1,140)
        with self.assertRaises(Unavailable):
            rotate(revoked,revoked.tag,self.ctrl,"pg-backup",self.keys["pg-backup"],140,250,550)

    def test_revoke_active_blocks_new_binding(self):
        revoked=revoke(self.registry,self.registry.tag,self.ctrl,"sqlite-backup",1,120)
        with self.assertRaises(Unavailable):
            bind_backup(revoked,revoked.tag,self.ctrl,self.backup_digest,130)

    def test_expiration_boundaries(self):
        with self.assertRaises(Unavailable):
            bind_backup(self.registry,self.registry.tag,self.ctrl,self.backup_digest,200)
        with self.assertRaises(Unavailable):
            self.recover(now=500)
        self.assertEqual(self.recover(now=499).get("audit-chain"),self.keys["audit-chain"])

    def test_latest_registry_anchor_required(self):
        rotated=rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",secrets.token_bytes(32),120,250,550)
        with self.assertRaises(Unavailable):
            self.recover(self.registry,expected_registry_tag=rotated.tag)
        with self.assertRaises(Unavailable):
            self.recover(rotated,approvals=self.approvals())

    def test_dual_custody_required(self):
        a,b=self.approvals()
        for approvals in ((a,), (a,a), (a,replace(b,tag="0"*64)),
                          (a,replace(b,role="recovery")), (a,replace(b,backup_tag="0"*64))):
            with self.subTest(case="invalid"),self.assertRaises(Unavailable):
                self.recover(approvals=approvals)

    def test_approval_expiry_and_future(self):
        for issued,now in ((150,270),(151,150)):
            with self.subTest(issued=issued,now=now),self.assertRaises(Unavailable):
                self.recover(approvals=self.approvals(now=issued),now=now)

    def test_missing_and_wrong_key_material(self):
        m=dict(self.material)
        del m[("pg-backup",1)]
        with self.assertRaises(Unavailable):
            self.recover(material=m)
        m[("pg-backup",1)]=secrets.token_bytes(32)
        with self.assertRaises(Unavailable):
            self.recover(material=m)

    def test_custodian_key_reuse(self):
        k=self.custody["recovery"]
        for pair in ({"recovery":k,"security":k},{"recovery":k,"security":self.ctrl},
                     {"recovery":k,"security":self.keys["audit-chain"]}):
            with self.subTest(case="reused"),self.assertRaises(Unavailable):
                self.recover(custodian_keys=pair)

    def test_cross_purpose_key_reuse(self):
        bad={**self.keys,"pg-backup":self.keys["sqlite-backup"]}
        with self.assertRaises(Unavailable):
            initialize(bad,100,200,500,self.ctrl)
        with self.assertRaises(Unavailable):
            rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",self.keys["sqlite-backup"],120,250,550)

    def test_tampered_metadata_and_wrong_package(self):
        bad=replace(self.registry,updated=101)
        with self.assertRaises(Unavailable):
            self.recover(bad)
        with self.assertRaises(Unavailable):
            self.recover(observed_backup_digest="0"*64)
        with self.assertRaises(Unavailable):
            self.recover(expected_binding_tag="0"*64)

    def test_monotonic_time_and_validity(self):
        for now,issue,recovery in ((100,250,550),(120,120,550),(120,250,249)):
            with self.subTest(now=now,issue=issue,recovery=recovery),self.assertRaises(Unavailable):
                rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",secrets.token_bytes(32),now,issue,recovery)

    def test_actual_old_encrypted_package_recovery(self):
        with TemporaryDirectory() as tmp:
            root=Path(tmp)
            source=root/"source"
            source.mkdir(mode=0o700)
            (source/"PG_VERSION").write_bytes(b"17\n")
            (source/"data").write_bytes(b"synthetic")
            backup=root/"backup"
            backup.mkdir(mode=0o700)
            blob,r=create_pg_backup(source,self.keys["pg-backup"])
            write_bundle(backup,blob,r)
            joint=JointEvidence("1"*64,"2"*64,r.manifest_digest,(),(),"3"*64)
            tag=package_tag(joint,r,self.keys["package-binding"])
            digest=hashlib.sha256((receipt_json(r)+tag).encode()).hexdigest()
            bound=bind_backup(self.registry,self.registry.tag,self.ctrl,digest,110)
            reg=rotate(self.registry,self.registry.tag,self.ctrl,"pg-backup",secrets.token_bytes(32),120,250,550)
            resolved=self.recover(reg,binding=bound,expected_binding_tag=bound.tag,observed_backup_digest=digest,
                                  approvals=self.approvals(reg,bound))
            restore_pg(backup,root/"quarantine",r,joint,tag,resolved.get("pg-backup"),resolved.get("package-binding"))
            self.assertEqual((root/"quarantine"/"data").read_bytes(),b"synthetic")
            revoked=revoke(reg,reg.tag,self.ctrl,"pg-backup",1,160)
            with self.assertRaises(Unavailable):
                self.recover(revoked,now=170,binding=bound,expected_binding_tag=bound.tag,observed_backup_digest=digest,
                             approvals=self.approvals(revoked,bound,170))

    def test_unrelated_registry_denied(self):
        unrelated=initialize(self.keys,100,200,500,self.ctrl)
        with self.assertRaises(Unavailable):
            self.recover(unrelated)

    def test_metadata_roundtrip_and_tamper(self):
        text=registry_json(self.registry)
        parsed=parse_registry(text)
        verify_registry(parsed,self.ctrl,self.registry.tag)
        with self.assertRaises(Unavailable):
            parse_registry(text.replace('"revision":','"revision":1,"revision":',1))
        changed=parse_registry(text.replace('"updated":100','"updated":101'))
        with self.assertRaises(Unavailable):
            verify_registry(changed,self.ctrl,self.registry.tag)
