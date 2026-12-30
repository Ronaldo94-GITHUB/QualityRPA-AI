from concurrent.futures import ThreadPoolExecutor
from dataclasses import asdict
import json
import os
import secrets
import subprocess
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_recovery_key_lifecycle import (PURPOSES,CUSTODIANS,initialize,bind_backup,
                                                 approve,resolve_recovery,rotate)
from scripts.retention_custodian_process import request_approval,RecoveryGate


class CustodianProcessTests(unittest.TestCase):
    def setUp(self):
        self.registry_key=secrets.token_bytes(32)
        self.keys={p:secrets.token_bytes(32) for p in PURPOSES}
        self.custody={r:secrets.token_bytes(32) for r in CUSTODIANS}
        self.reg=initialize(self.keys,100,200,500,self.registry_key)
        self.binding=bind_backup(self.reg,self.reg.tag,self.registry_key,"1"*64,110)
        self.approvals=tuple(request_approval(r,self.custody[r],self.reg.tag,self.binding.tag,150) for r in CUSTODIANS)
        self.args=dict(registry=self.reg,expected_registry_tag=self.reg.tag,registry_key=self.registry_key,
                       binding=self.binding,expected_binding_tag=self.binding.tag,approvals=self.approvals,
                       custodian_keys=self.custody,material={(p,1):k for p,k in self.keys.items()},
                       now=150,observed_backup_digest="1"*64)

    def test_two_actual_process_approvals(self):
        self.assertEqual(tuple(a.role for a in self.approvals),CUSTODIANS)
        result=resolve_recovery(**self.args)
        self.assertEqual(result.get("pg-backup"),self.keys["pg-backup"])

    def test_one_role_process_cannot_impersonate_other(self):
        wrong=request_approval("security",self.custody["recovery"],self.reg.tag,self.binding.tag,150)
        with self.assertRaises(Unavailable):
            resolve_recovery(**{**self.args,"approvals":(self.approvals[0],wrong)})

    def test_process_channel_excludes_other_keys_and_argv(self):
        role="security"
        a=approve(role,self.custody[role],self.reg.tag,self.binding.tag,150)
        def fake(args,**kw):
            body=json.loads(kw["input"])
            self.assertEqual(body["key"],self.custody[role].hex())
            self.assertNotIn(self.custody["recovery"].hex(),kw["input"])
            self.assertNotIn(self.custody[role].hex()," ".join(args))
            self.assertNotIn(self.custody[role].hex(),kw["env"].values())
            return subprocess.CompletedProcess(args,0,json.dumps({"pid":os.getpid()+1,"approval":asdict(a)}),"")
        with patch("scripts.retention_custodian_process.subprocess.run",side_effect=fake):
            self.assertEqual(request_approval(role,self.custody[role],self.reg.tag,self.binding.tag,150),a)

    def test_bad_process_response_denied(self):
        with patch("scripts.retention_custodian_process.subprocess.run",return_value=subprocess.CompletedProcess([],0,"{}","")):
            with self.assertRaises(Unavailable):
                request_approval("security",self.custody["security"],self.reg.tag,self.binding.tag,150)

    def test_replay_gate_one_success(self):
        gate=RecoveryGate()
        def attempt(_):
            try:
                gate.resolve(**self.args)
                return "allowed"
            except Unavailable:
                return "denied"
        with ThreadPoolExecutor(max_workers=2) as pool:
            self.assertEqual(sorted(pool.map(attempt,(1,2))),["allowed","denied"])

    def test_failed_resolution_does_not_consume_pair(self):
        gate=RecoveryGate()
        with self.assertRaises(Unavailable):
            gate.resolve(**{**self.args,"material":{}})
        self.assertEqual(gate.resolve(**self.args).get("pg-backup"),self.keys["pg-backup"])

    def test_rotated_registry_requires_fresh_process_approvals(self):
        updated=rotate(self.reg,self.reg.tag,self.registry_key,"pg-backup",secrets.token_bytes(32),120,250,550)
        args={**self.args,"registry":updated,"expected_registry_tag":updated.tag}
        with self.assertRaises(Unavailable):
            RecoveryGate().resolve(**args)
        args["approvals"]=tuple(request_approval(r,self.custody[r],updated.tag,self.binding.tag,150) for r in CUSTODIANS)
        self.assertEqual(RecoveryGate().resolve(**args).get("pg-backup"),self.keys["pg-backup"])
