from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import json
from pathlib import Path
import secrets
import shutil
import sqlite3
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor,initialize_ledger,PersistentRecoveryGate
from app.quality_recovery_key_lifecycle import PURPOSES,CUSTODIANS,initialize,bind_backup,approve,registry_json


class CustodyLedgerTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        self.anchor_root=self.root/"anchor"
        self.anchor_root.mkdir(mode=0o700)
        self.ledger_root=self.root/"ledger"
        self.ledger_root.mkdir(mode=0o700)
        self.path=self.ledger_root/"consumed.sqlite"
        self.ledger_key,self.registry_key=(secrets.token_bytes(32) for _ in range(2))
        self.keys={p:secrets.token_bytes(32) for p in PURPOSES}
        self.custody={r:secrets.token_bytes(32) for r in CUSTODIANS}
        self.reg=initialize(self.keys,100,200,500,self.registry_key)
        self.binding=bind_backup(self.reg,self.reg.tag,self.registry_key,"1"*64,110)
        self.approvals=tuple(approve(r,self.custody[r],self.reg.tag,self.binding.tag,150) for r in CUSTODIANS)
        self.args=dict(registry=self.reg,expected_registry_tag=self.reg.tag,registry_key=self.registry_key,
                       binding=self.binding,expected_binding_tag=self.binding.tag,approvals=self.approvals,
                       custodian_keys=self.custody,material={(p,1):k for p,k in self.keys.items()},
                       now=150,observed_backup_digest="1"*64)
        self.anchor=FileAnchor(self.anchor_root)
        self.genesis=initialize_ledger(self.path,self.ledger_key,self.anchor)

    def gate(self):
        return PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.anchor_root))

    def test_persisted_replay_refused(self):
        self.assertEqual(self.gate().resolve(**self.args).get("pg-backup"),self.keys["pg-backup"])
        self.assertEqual(self.anchor.load().count,1)
        with self.assertRaises(Unavailable):
            self.gate().resolve(**self.args)

    def test_recombined_approval_pair_denied(self):
        self.gate().resolve(**self.args)
        replacement=approve("security",self.custody["security"],self.reg.tag,self.binding.tag,151)
        with self.assertRaises(Unavailable):
            self.gate().resolve(**{**self.args,"approvals":(self.approvals[0],replacement),"now":151})
        self.assertEqual(self.anchor.load().count,1)

    def test_fresh_pair_after_consumption(self):
        self.gate().resolve(**self.args)
        fresh=tuple(approve(r,self.custody[r],self.reg.tag,self.binding.tag,151) for r in CUSTODIANS)
        self.gate().resolve(**{**self.args,"approvals":fresh,"now":151})
        self.assertEqual(self.anchor.load().count,2)

    def test_two_handles_single_winner(self):
        def attempt(_):
            try:
                self.gate().resolve(**self.args)
                return "allowed"
            except Unavailable:
                return "denied"
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt,(1,2))),["allowed","denied"])
        self.assertEqual(self.anchor.load().count,1)

    def test_commit_before_anchor_failure_blocks_release(self):
        gate=self.gate()
        with patch.object(gate._anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                gate.resolve(**self.args)
        self.assertEqual(self.anchor.load(),self.genesis)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0],1)
        with self.assertRaises(Unavailable):
            self.gate().resolve(**self.args)

    def test_tampered_ledger_denied(self):
        self.gate().resolve(**self.args)
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE consumed SET binding_tag=? WHERE seq=1",("0"*64,))
        with self.assertRaises(Unavailable):
            self.gate().resolve(**self.args)

    def test_rollback_ledger_denied(self):
        old=self.root/"old.sqlite"
        shutil.copy2(self.path,old)
        self.gate().resolve(**self.args)
        shutil.copy2(old,self.path)
        with self.assertRaises(Unavailable):
            self.gate().resolve(**self.args)

    def test_rollback_anchor_denied(self):
        old=(self.anchor_root/"anchor.json").read_bytes()
        self.gate().resolve(**self.args)
        (self.anchor_root/"anchor.json").write_bytes(old)
        with self.assertRaises(Unavailable):
            self.gate().resolve(**self.args)

    def test_bad_key_material_does_not_consume(self):
        with self.assertRaises(Unavailable):
            self.gate().resolve(**{**self.args,"material":{}})
        self.assertEqual(self.anchor.load(),self.genesis)
        self.gate().resolve(**self.args)

    def test_ledger_key_separation(self):
        same=self.root/"same.sqlite"
        separate=self.root/"same-anchor"
        separate.mkdir(mode=0o700)
        anchor=FileAnchor(separate)
        initialize_ledger(same,self.registry_key,anchor)
        with self.assertRaises(Unavailable):
            PersistentRecoveryGate(same,self.registry_key,anchor).resolve(**self.args)

    def test_replay_from_fresh_python_process(self):
        self.gate().resolve(**self.args)
        payload={"path":str(self.path),"anchor":str(self.anchor_root),"ledger":self.ledger_key.hex(),
                 "registry":registry_json(self.reg),"registry_key":self.registry_key.hex(),
                 "binding":asdict(self.binding),"approvals":[asdict(a) for a in self.approvals],
                 "custody":{r:k.hex() for r,k in self.custody.items()},"material":{p:k.hex() for p,k in self.keys.items()}}
        # Synthetic keys passed via stdin only; subprocess prints no material.
        code="""
import json,sys
from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor,PersistentRecoveryGate
from app.quality_recovery_key_lifecycle import parse_registry,Binding,Approval
d=json.load(sys.stdin)
r=parse_registry(d["registry"])
b=Binding(**{**d["binding"],"refs":tuple(tuple(x) for x in d["binding"]["refs"])})
try:
    PersistentRecoveryGate(d["path"],bytes.fromhex(d["ledger"]),FileAnchor(d["anchor"])).resolve(
       registry=r,expected_registry_tag=r.tag,registry_key=bytes.fromhex(d["registry_key"]),binding=b,
       expected_binding_tag=b.tag,approvals=tuple(Approval(**x) for x in d["approvals"]),
       custodian_keys={k:bytes.fromhex(v) for k,v in d["custody"].items()},
       material={(p,1):bytes.fromhex(v) for p,v in d["material"].items()},now=150,observed_backup_digest="1"*64)
except Unavailable:
    print("DENIED")
else:
    print("UNEXPECTED")
"""
        result=subprocess.run([sys.executable,"-c",code],input=json.dumps(payload),text=True,capture_output=True,timeout=10)
        self.assertEqual((result.returncode,result.stdout.strip()),(0,"DENIED"))

    def test_external_anchor_cas_stale_denied(self):
        self.gate().resolve(**self.args)
        with self.assertRaises(Unavailable):
            self.anchor.compare_and_set(self.genesis,self.anchor.load())
