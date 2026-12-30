from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from pathlib import Path
import secrets
from tempfile import TemporaryDirectory
from threading import Event
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor
from app.quality_custody_repair import ROLES
from app.quality_admin_credential_registry import AdminCredentialRegistry,AUTHORITIES,approve_change


class AdminCredentialRegistryTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for name in ("registry","anchor"):
            (self.root/name).mkdir(mode=0o700)
        self.instance=secrets.token_hex(16)
        self.key=secrets.token_bytes(32)
        self.authorities={r:secrets.token_bytes(32) for r in AUTHORITIES}
        self.admins={r:secrets.token_bytes(32) for r in ROLES}
        self.anchor=FileAnchor(self.root/"anchor")
        self.registry=AdminCredentialRegistry(self.root/"registry",self.key,self.authorities,self.anchor)
        self.genesis=self.registry.initialize(self.instance,self.admins,100)
        self.role=ROLES[0]
        self.new_key=secrets.token_bytes(32)

    def approvals(self,plan,at=101):
        return tuple(approve_change(r,self.authorities[r],plan,at) for r in AUTHORITIES)

    def plan(self,action="rotate",at=101,key=None):
        return self.registry.plan(self.instance,self.role,action,at,
                                  replacement_key=(key or self.new_key) if action=="rotate" else None)

    def apply(self,plan,approvals=None,at=101,key=None):
        return self.registry.apply(plan,self.approvals(plan,at) if approvals is None else approvals,at,
                                   replacement_key=(key or self.new_key) if plan.action=="rotate" else None)

    def assert_denied(self,expected,keys):
        with self.assertRaises(Unavailable):
            with self.registry.guard(expected,keys):
                self.fail("credential unexpectedly allowed")

    def test_rotate_reopen_old_key_and_snapshot_denied(self):
        plan=self.plan()
        current=self.apply(plan)
        self.registry=AdminCredentialRegistry(self.root/"registry",self.key,self.authorities,FileAnchor(self.root/"anchor"))
        updated={**self.admins,self.role:self.new_key}
        self.assert_denied(current,self.admins)
        self.assert_denied(self.genesis,self.admins)
        with self.registry.guard(current,updated):
            self.assertTrue(True)
        self.assertEqual(self.registry.inspect(self.instance)["roles"][self.role],dict(version=2,state="active"))

    def test_revocation_then_fresh_replacement(self):
        current=self.apply(self.plan("revoke"))
        self.assertFalse(self.registry.inspect(self.instance)["ready"])
        self.assert_denied(current,self.admins)
        plan=self.plan(at=102)
        latest=self.apply(plan,at=102)
        self.assert_denied(latest,self.admins)
        with self.registry.guard(latest,{**self.admins,self.role:self.new_key}):
            self.assertTrue(True)

    def test_historical_fingerprint_never_reused(self):
        self.apply(self.plan())
        for key in (self.admins[self.role],self.admins[ROLES[1]],self.authorities[AUTHORITIES[0]],self.key):
            with self.assertRaises(Unavailable):
                self.plan(at=102,key=key)

    def test_two_authorities_and_exact_plan_required(self):
        plan=self.plan()
        a,b=self.approvals(plan)
        for approvals in ((a,), (a,a), (a,replace(b,tag="0"*64)), (a,replace(b,plan_digest="0"*64))):
            with self.assertRaises(Unavailable):
                self.apply(plan,approvals)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_expired_future_and_backdated_approval_denied(self):
        plan=self.plan()
        for approval_at,now in ((101,221),(102,101),(100,101)):
            with self.assertRaises(Unavailable):
                self.apply(plan,self.approvals(plan,approval_at),now)

    def test_wrong_replacement_key_denied(self):
        with self.assertRaises(Unavailable):
            self.apply(self.plan(),key=secrets.token_bytes(32))
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_replayed_plan_denied(self):
        plan=self.plan()
        self.apply(plan)
        with self.assertRaises(Unavailable):
            self.apply(plan)

    def test_registry_event_tamper_denied(self):
        latest=self.apply(self.plan())
        self.registry._path(1).write_bytes(b"{}")
        self.assert_denied(latest,{**self.admins,self.role:self.new_key})

    def test_deleted_event_and_rollback_anchor_denied(self):
        old=(self.root/"anchor"/"anchor.json").read_bytes()
        self.apply(self.plan())
        (self.root/"anchor"/"anchor.json").write_bytes(old)
        self.assert_denied(self.genesis,self.admins)

    def test_interrupted_publication_blocks_even_old_keys(self):
        plan=self.plan()
        with patch.object(self.anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.apply(plan)
        self.assert_denied(self.genesis,self.admins)

    def test_substituted_lifecycle_authorities_denied(self):
        attacker=AdminCredentialRegistry(self.root/"registry",self.key,
                                         {r:secrets.token_bytes(32) for r in AUTHORITIES},self.anchor)
        with self.assertRaises(Unavailable):
            attacker.plan(self.instance,self.role,"rotate",101,replacement_key=self.new_key)

    def test_raw_keys_and_approval_tags_not_persisted(self):
        plan=self.plan()
        approvals=self.approvals(plan)
        self.apply(plan,approvals)
        keys=[self.key,self.new_key,*self.admins.values(),*self.authorities.values()]
        for p in (self.root/"registry").glob("*.json"):
            raw=p.read_bytes()
            for k in keys:
                self.assertNotIn(k.hex().encode(),raw)
            for a in approvals:
                self.assertNotIn(a.tag.encode(),raw)

    def test_change_serializes_with_authorized_use(self):
        plan=self.plan()
        entered,release=Event(),Event()
        def use():
            with self.registry.guard(self.genesis,self.admins):
                entered.set()
                if not release.wait(2):
                    raise RuntimeError("test timeout")
        with ThreadPoolExecutor(max_workers=2) as pool:
            active=pool.submit(use)
            try:
                self.assertTrue(entered.wait(2))
                changed=pool.submit(self.apply,plan)
                self.assertFalse(changed.done())
            finally:
                release.set()
            active.result(timeout=3)
            latest=changed.result(timeout=3)
        self.assert_denied(latest,self.admins)

    def test_double_revoke_denied(self):
        self.apply(self.plan("revoke"))
        with self.assertRaises(Unavailable):
            self.plan("revoke",at=102)

    def test_deleted_tail_denied(self):
        latest=self.apply(self.plan())
        self.registry._path(1).unlink()
        self.assert_denied(latest,{**self.admins,self.role:self.new_key})

    def test_genesis_tamper_denied(self):
        (self.registry.root/"genesis.json").write_bytes(b"{}")
        self.assert_denied(self.genesis,self.admins)

    def test_duplicate_authority_keys_denied(self):
        with self.assertRaises(Unavailable):
            AdminCredentialRegistry(self.root/"registry",self.key,
                                    {r:self.authorities[AUTHORITIES[0]] for r in AUTHORITIES},self.anchor)

    def test_planning_read_only(self):
        before={p.name:p.read_bytes() for p in self.registry.root.glob("*.json")}
        self.plan()
        self.assertEqual(self.anchor.load(),self.genesis)
        self.assertEqual({p.name:p.read_bytes() for p in self.registry.root.glob("*.json")},before)
