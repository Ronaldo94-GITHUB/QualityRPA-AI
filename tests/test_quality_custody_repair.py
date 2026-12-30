from dataclasses import replace
from pathlib import Path
import secrets
import sqlite3
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch

from app.identity import Unavailable
from app.quality_custody_ledger import FileAnchor, initialize_ledger, PersistentRecoveryGate
from app.quality_custody_repair import WitnessStore, ROLES, inspect_repair, approve_repair, apply_repair
from app.quality_recovery_key_lifecycle import PURPOSES, CUSTODIANS, initialize, bind_backup, approve


class AdminRepairTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        for name in ("anchor","ledger","witness"):
            (self.root/name).mkdir(mode=0o700)
        self.path=self.root/"ledger"/"consumed.sqlite"
        self.ledger_key,self.registry_key,self.witness_key=(secrets.token_bytes(32) for _ in range(3))
        self.keys={p:secrets.token_bytes(32) for p in PURPOSES}
        self.custody={r:secrets.token_bytes(32) for r in CUSTODIANS}
        self.admin={r:secrets.token_bytes(32) for r in ROLES}
        self.reg=initialize(self.keys,100,200,500,self.registry_key)
        self.binding=bind_backup(self.reg,self.reg.tag,self.registry_key,"1"*64,110)
        self.args=dict(registry=self.reg,expected_registry_tag=self.reg.tag,registry_key=self.registry_key,
                       binding=self.binding,expected_binding_tag=self.binding.tag,approvals=self.pair(150),
                       custodian_keys=self.custody,material={(p,1):k for p,k in self.keys.items()},
                       now=150,observed_backup_digest="1"*64)
        self.anchor=FileAnchor(self.root/"anchor")
        self.genesis=initialize_ledger(self.path,self.ledger_key,self.anchor)
        self.witness=WitnessStore(self.root/"witness",self.witness_key)
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness)

    def pair(self,at):
        return tuple(approve(r,self.custody[r],self.reg.tag,self.binding.tag,at) for r in CUSTODIANS)

    def fail_publish(self,gate=None):
        gate=gate or self.gate
        with patch.object(gate._anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                gate.resolve(**self.args)
        self.assertEqual(self.anchor.load(),self.genesis)

    def plan(self):
        self.fail_publish()
        return inspect_repair(self.gate,self.witness)

    def admins(self,plan,at=151):
        return tuple(approve_repair(r,self.admin[r],plan,at) for r in ROLES)

    def apply(self,plan,approvals=None,now=151,keys=None):
        return apply_repair(self.gate,self.witness,plan,self.admins(plan) if approvals is None else approvals,
                            self.admin if keys is None else keys,now)

    def test_forward_only_repair_keeps_old_pair_consumed(self):
        self.fail_publish()
        before=self.path.read_bytes()
        # Re-open both stores to demonstrate persistence.
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.root/"anchor"),
                                          witness=WitnessStore(self.root/"witness",self.witness_key))
        plan=inspect_repair(self.gate,self.witness)
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.anchor.load(),self.genesis)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        result=self.apply(plan)
        self.assertEqual(result,dict(anchor_advanced=True,manual_review_required=True,keys_released=False,
                                     automatic_replay=False,approval_reactivation=False,production=False))
        self.assertEqual(self.path.read_bytes(),before)
        self.assertEqual(self.anchor.load(),plan.current)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        with self.assertRaises(Unavailable):
            self.apply(plan)
        self.assertEqual(self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152}).get("pg-backup"),self.keys["pg-backup"])
        self.assertEqual(self.anchor.load().count,2)

    def test_unwitnessed_event_rejected(self):
        self.fail_publish(PersistentRecoveryGate(self.path,self.ledger_key,self.anchor))
        with self.assertRaises(Unavailable):
            inspect_repair(self.gate,self.witness)

    def test_witness_tamper_rejected(self):
        p=self.plan()
        self.witness._path(p.current).write_bytes(b"{}")
        with self.assertRaises(Unavailable):
            self.apply(p)

    def test_ledger_tamper_rejected(self):
        p=self.plan()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE consumed SET tag=?",("0"*64,))
        with self.assertRaises(Unavailable):
            self.apply(p)

    def test_missing_duplicate_wrong_admin_rejected(self):
        p=self.plan()
        a,b=self.admins(p)
        for approvals in ((a,), (a,a), (a,replace(b,tag="0"*64)), (a,replace(b,plan_digest="0"*64))):
            with self.subTest(approvals=len(approvals)),self.assertRaises(Unavailable):
                self.apply(p,approvals)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_expired_future_and_backdated_admin_rejected(self):
        p=self.plan()
        for at,now in ((151,271),(152,151),(149,151)):
            with self.subTest(at=at,now=now),self.assertRaises(Unavailable):
                self.apply(p,self.admins(p,at),now)

    def test_separate_admin_and_witness_keys(self):
        p=self.plan()
        for collision in (self.ledger_key,self.witness_key,self.admin[ROLES[0]]):
            with self.assertRaises(Unavailable):
                self.apply(p,keys={ROLES[0]:self.admin[ROLES[0]],ROLES[1]:collision})
        with self.assertRaises(Unavailable):
            PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,
                                   witness=WitnessStore(self.root/"witness",self.ledger_key))

    def test_witness_key_cannot_reuse_material(self):
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,
                                    witness=WitnessStore(self.root/"witness",self.registry_key))
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_no_divergence_cannot_repair(self):
        self.gate.resolve(**self.args)
        with self.assertRaises(Unavailable):
            inspect_repair(self.gate,self.witness)

    def test_multiple_events_ahead_rejected(self):
        before=(self.root/"anchor"/"anchor.json").read_bytes()
        self.gate.resolve(**self.args)
        self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        (self.root/"anchor"/"anchor.json").write_bytes(before)
        with self.assertRaises(Unavailable):
            inspect_repair(self.gate,self.witness)

    def test_failed_repair_remains_blocked(self):
        p=self.plan()
        with patch.object(self.anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.apply(p)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_conflicting_witness_refused(self):
        p=self.plan()
        with self.assertRaises(Unavailable):
            self.witness.record(p.previous,replace(p.current,head="0"*64))
        self.assertEqual(inspect_repair(self.gate,self.witness),p)

    def test_forked_anchor_rejected(self):
        p=self.plan()
        with patch.object(self.anchor,"load",return_value=replace(p.previous,head="0"*64)):
            with self.assertRaises(Unavailable):
                inspect_repair(self.gate,self.witness)

    def test_anchor_ahead_rejected(self):
        p=self.plan()
        with patch.object(self.anchor,"load",return_value=replace(p.current,count=2)):
            with self.assertRaises(Unavailable):
                inspect_repair(self.gate,self.witness)

    def test_witness_write_failure_rolls_back(self):
        with patch.object(self.witness,"record",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.gate.resolve(**self.args)
        with sqlite3.connect(self.path) as db:
            self.assertEqual(db.execute("SELECT count(*) FROM consumed").fetchone()[0],0)
        self.assertEqual(self.anchor.load(),self.genesis)

    @unittest.skipUnless(__import__("sys").platform=="linux","Linux disposable process required")
    def test_child_exit_after_commit_requires_admin_reconciliation(self):
        import multiprocessing
        from scripts.ci_quality_retention_joint_recovery import _interrupted_publication
        child=multiprocessing.get_context("fork").Process(
            target=_interrupted_publication,
            args=(self.path,self.ledger_key,self.root/"anchor",self.root/"witness",self.witness_key,self.args))
        child.start()
        try:
            child.join(10)
            self.assertFalse(child.is_alive())
            self.assertEqual(child.exitcode,73)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        self.assertEqual(self.anchor.load(),self.genesis)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        plan=inspect_repair(self.gate,self.witness)
        before=self.path.read_bytes()
        self.assertFalse(self.apply(plan)["keys_released"])
        self.assertEqual(self.path.read_bytes(),before)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,2)

    def audited_gate(self,audit_key=None):
        from app.quality_admin_repair_audit import AdminRepairAudit
        for name in ("admin-audit","admin-audit-anchor"):
            (self.root/name).mkdir(mode=0o700)
        audit=AdminRepairAudit(self.root/"admin-audit",audit_key or secrets.token_bytes(32),
                               FileAnchor(self.root/"admin-audit-anchor"))
        audit.initialize(self.genesis)
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,admin_audit=audit)
        return audit

    def test_admin_audit_success_and_fresh_recovery(self):
        audit=self.audited_gate()
        plan=self.plan()
        self.assertEqual(audit.inspect(self.genesis.instance),dict(events=0,pending=False,last_completed_count=0))
        self.apply(plan)
        self.assertEqual(audit.inspect(self.genesis.instance),dict(events=2,pending=False,last_completed_count=1))
        self.assertEqual(self.anchor.load(),plan.current)
        for file in audit.root.iterdir():
            data=file.read_bytes()
            self.assertNotIn(self.ledger_key.hex().encode(),data)
            for a in self.admins(plan):
                self.assertNotIn(a.tag.encode(),data)
        self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,2)

    def test_admin_audit_denial_does_not_advance(self):
        audit=self.audited_gate()
        plan=self.plan()
        with self.assertRaises(Unavailable):
            self.apply(plan,self.admins(plan)[:1])
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],0)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_admin_audit_pending_after_failed_anchor(self):
        audit=self.audited_gate()
        plan=self.plan()
        with patch.object(self.anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.apply(plan)
        self.assertTrue(audit.inspect(self.genesis.instance)["pending"])
        with self.assertRaises(Unavailable):
            self.apply(plan)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_admin_audit_pending_after_completed_repair_cas(self):
        audit=self.audited_gate()
        plan=self.plan()
        with patch.object(audit,"complete",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.apply(plan)
        self.assertEqual(self.anchor.load(),plan.current)
        self.assertTrue(audit.inspect(self.genesis.instance)["pending"])
        with self.assertRaises(Unavailable):
            self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})

    def test_admin_audit_tamper_blocks_fresh_pair(self):
        audit=self.audited_gate()
        plan=self.plan()
        self.apply(plan)
        audit._path(1).write_bytes(b"{}")
        with self.assertRaises(Unavailable):
            self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})

    def test_admin_audit_tail_deletion_denied(self):
        audit=self.audited_gate()
        plan=self.plan()
        self.apply(plan)
        audit._path(2).unlink()
        with self.assertRaises(Unavailable):
            audit.inspect(self.genesis.instance)

    def test_admin_audit_anchor_rollback_denied(self):
        audit=self.audited_gate()
        previous=(audit._anchor.root/"anchor.json").read_bytes()
        plan=self.plan()
        self.apply(plan)
        (audit._anchor.root/"anchor.json").write_bytes(previous)
        with self.assertRaises(Unavailable):
            audit.inspect(self.genesis.instance)

    def test_admin_audit_failed_publication_blocks_anchor(self):
        audit=self.audited_gate()
        plan=self.plan()
        with patch.object(audit._anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                self.apply(plan)
        self.assertEqual(self.anchor.load(),self.genesis)
        with self.assertRaises(Unavailable):
            audit.inspect(self.genesis.instance)

    def test_admin_audit_key_reuse_denied(self):
        with self.assertRaises(Unavailable):
            self.audited_gate(self.witness_key)

    def test_admin_audit_separation_from_admin_keys(self):
        audit=self.audited_gate(self.admin[ROLES[0]])
        plan=self.plan()
        with self.assertRaises(Unavailable):
            self.apply(plan)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],0)

    def pinned_gate(self):
        from app.quality_admin_repair_audit import AdminRepairAudit
        for name in ("pinned-ledger","pinned-anchor","pinned-witness","pinned-audit","pinned-audit-anchor"):
            (self.root/name).mkdir(mode=0o700)
        self.path=self.root/"pinned-ledger"/"consumed.sqlite"
        self.anchor=FileAnchor(self.root/"pinned-anchor")
        self.witness=WitnessStore(self.root/"pinned-witness",self.witness_key)
        audit=AdminRepairAudit(self.root/"pinned-audit",secrets.token_bytes(32),
                               FileAnchor(self.root/"pinned-audit-anchor"))
        self.genesis=initialize_ledger(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                       admin_audit=audit,admin_keys=self.admin)
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                         admin_audit=audit,admin_keys=self.admin)
        return audit

    def test_pinned_profile_normal_recovery_and_reopen(self):
        audit=self.pinned_gate()
        self.gate.resolve(**self.args)
        reopened=PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.anchor.root),
                                         witness=self.witness,admin_audit=audit,admin_keys=self.admin)
        with self.assertRaises(Unavailable):
            reopened.resolve(**self.args)
        reopened.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,2)

    def test_pinned_profile_cannot_omit_audit_or_admin_keys(self):
        audit=self.pinned_gate()
        for options in ({},{"witness":self.witness},{"witness":self.witness,"admin_audit":audit}):
            gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,**options)
            with self.subTest(mode=len(options)),self.assertRaises(Unavailable):
                gate.resolve(**self.args)
        self.assertEqual(self.anchor.load(),self.genesis)

    def test_pinned_profile_rejects_substituted_admin_keys(self):
        audit=self.pinned_gate()
        substituted={r:secrets.token_bytes(32) for r in ROLES}
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                    admin_audit=audit,admin_keys=substituted)
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)
        plan=self.plan()
        approvals=tuple(approve_repair(r,substituted[r],plan,151) for r in ROLES)
        with self.assertRaises(Unavailable):
            self.apply(plan,approvals,keys=substituted)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],0)

    def test_pinned_profile_rejects_replaced_witness_key(self):
        audit=self.pinned_gate()
        replacement=WitnessStore(self.witness.root,secrets.token_bytes(32))
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=replacement,
                                    admin_audit=audit,admin_keys=self.admin)
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)

    def test_pinned_profile_rejects_new_audit_root(self):
        from app.quality_admin_repair_audit import AdminRepairAudit
        audit=self.pinned_gate()
        for name in ("other-audit","other-audit-anchor"):
            (self.root/name).mkdir(mode=0o700)
        replacement=AdminRepairAudit(self.root/"other-audit",audit._key,FileAnchor(self.root/"other-audit-anchor"))
        replacement.initialize(self.genesis)
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                    admin_audit=replacement,admin_keys=self.admin)
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)

    def test_pinned_profile_schema_downgrade_denied(self):
        self.pinned_gate()
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA user_version=1")
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor)
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_pinned_profile_metadata_tamper_denied(self):
        self.pinned_gate()
        with sqlite3.connect(self.path) as db:
            db.execute("UPDATE meta SET profile=?",("0"*64,))
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_pinned_profile_repair_then_new_pair(self):
        audit=self.pinned_gate()
        plan=self.plan()
        self.assertEqual(plan.previous,self.genesis)
        with self.assertRaises(Unavailable):
            inspect_repair(PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness),self.witness)
        self.apply(plan)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],2)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,2)

    def test_pinned_profile_partial_initialization_refused(self):
        (self.root/"partial-anchor").mkdir(mode=0o700)
        partial=self.root/"ledger"/"partial.sqlite"
        with self.assertRaises(Unavailable):
            initialize_ledger(partial,self.ledger_key,FileAnchor(self.root/"partial-anchor"),witness=self.witness)
        self.assertFalse(partial.exists())

    def test_pinned_profile_role_key_collision_denied(self):
        audit=self.pinned_gate()
        with self.assertRaises(Unavailable):
            PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,admin_audit=audit,
                                   admin_keys={r:self.admin[ROLES[0]] for r in ROLES})

    @unittest.skipUnless(__import__("sys").platform=="linux","Linux disposable process required")
    def test_pinned_profile_child_exit_and_audited_recovery(self):
        import multiprocessing
        from scripts.ci_quality_retention_joint_recovery import _interrupted_publication
        audit=self.pinned_gate()
        child=multiprocessing.get_context("fork").Process(
            target=_interrupted_publication,
            args=(self.path,self.ledger_key,self.anchor.root,self.witness.root,self.witness_key,self.args,audit,self.admin))
        child.start()
        try:
            child.join(10)
            self.assertFalse(child.is_alive())
            self.assertEqual(child.exitcode,73)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        self.assertEqual(self.anchor.load(),self.genesis)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],0)
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.anchor.root),
                                         witness=self.witness,admin_audit=audit,admin_keys=self.admin)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        plan=inspect_repair(self.gate,self.witness)
        original=self.path.read_bytes()
        result=self.apply(plan)
        self.assertFalse(result["keys_released"])
        self.assertEqual(self.path.read_bytes(),original)
        self.assertEqual(audit.inspect(self.genesis.instance),dict(events=2,pending=False,last_completed_count=1))
        fresh={**self.args,"approvals":self.pair(152),"now":152}
        omitted=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness)
        with self.assertRaises(Unavailable):
            omitted.resolve(**fresh)
        self.assertEqual(self.anchor.load().count,1)
        self.gate.resolve(**fresh)
        self.assertEqual(self.anchor.load().count,2)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],2)

    def emergency_gate(self):
        from app.quality_admin_repair_audit import AdminRepairAudit
        from app.quality_custody_emergency import EmergencyStop
        for name in ("stop-ledger","stop-anchor","stop-witness","stop-audit","stop-audit-anchor",
                     "stop-status","stop-status-anchor"):
            (self.root/name).mkdir(mode=0o700)
        self.path=self.root/"stop-ledger"/"consumed.sqlite"
        self.anchor=FileAnchor(self.root/"stop-anchor")
        self.witness=WitnessStore(self.root/"stop-witness",self.witness_key)
        audit=AdminRepairAudit(self.root/"stop-audit",secrets.token_bytes(32),
                               FileAnchor(self.root/"stop-audit-anchor"))
        self.emergency_key=secrets.token_bytes(32)
        stop=EmergencyStop(self.root/"stop-status",secrets.token_bytes(32),self.emergency_key,
                           FileAnchor(self.root/"stop-status-anchor"))
        self.genesis=initialize_ledger(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                       admin_audit=audit,admin_keys=self.admin,emergency=stop)
        self.gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                         admin_audit=audit,admin_keys=self.admin,emergency=stop)
        return stop,audit

    def freeze_request(self,issued=150,key=None):
        from app.quality_custody_emergency import authorize_freeze
        return authorize_freeze(self.genesis.instance,"credential-compromise",issued,key or self.emergency_key)

    def test_emergency_freeze_blocks_new_recovery_after_restart(self):
        stop,audit=self.emergency_gate()
        self.gate.resolve(**self.args)
        self.assertEqual(stop.inspect(self.genesis.instance)["frozen"],False)
        self.assertTrue(stop.freeze(self.freeze_request(151),151)["frozen"])
        reopened=PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.anchor.root),
                                         witness=self.witness,admin_audit=audit,admin_keys=self.admin,emergency=stop)
        with self.assertRaises(Unavailable):
            reopened.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,1)
        self.assertFalse(stop.inspect(self.genesis.instance)["automatic_unfreeze"])

    def test_emergency_omission_and_schema_downgrade_denied(self):
        stop,audit=self.emergency_gate()
        omitted=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                        admin_audit=audit,admin_keys=self.admin)
        with self.assertRaises(Unavailable):
            omitted.resolve(**self.args)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA user_version=2")
        with self.assertRaises(Unavailable):
            omitted.resolve(**self.args)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_emergency_wrong_expired_future_authorization_denied(self):
        stop,_=self.emergency_gate()
        for req,at in ((self.freeze_request(key=secrets.token_bytes(32)),150),
                       (self.freeze_request(),270),(self.freeze_request(151),150)):
            with self.assertRaises(Unavailable):
                stop.freeze(req,at)
        self.assertFalse(stop.inspect(self.genesis.instance)["frozen"])
        self.gate.resolve(**self.args)

    def test_emergency_freeze_blocks_admin_repair(self):
        stop,audit=self.emergency_gate()
        plan=self.plan()
        stop.freeze(self.freeze_request(151),151)
        with self.assertRaises(Unavailable):
            self.apply(plan)
        self.assertEqual(self.anchor.load(),self.genesis)
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],0)
        self.assertEqual(inspect_repair(self.gate,self.witness),plan)

    def test_emergency_partial_publication_blocks_recovery(self):
        stop,_=self.emergency_gate()
        with patch.object(stop._anchor,"compare_and_set",side_effect=Unavailable):
            with self.assertRaises(Unavailable):
                stop.freeze(self.freeze_request(),150)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        with self.assertRaises(Unavailable):
            stop.inspect(self.genesis.instance)

    def test_emergency_delete_record_or_rollback_anchor_denied(self):
        stop,_=self.emergency_gate()
        previous=(stop._anchor.root/"anchor.json").read_bytes()
        stop.freeze(self.freeze_request(),150)
        (stop._anchor.root/"anchor.json").write_bytes(previous)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_emergency_credential_collisions_denied(self):
        from app.quality_custody_emergency import EmergencyStop
        stop,audit=self.emergency_gate()
        replacement=EmergencyStop(stop.root,stop._key,self.admin[ROLES[0]],stop._anchor)
        with self.assertRaises(Unavailable):
            PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                   admin_audit=audit,admin_keys=self.admin,emergency=replacement)

    def test_emergency_freeze_serializes_inflight_release(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        stop,_=self.emergency_gate()
        entered,finish=Event(),Event()
        original=self.anchor.compare_and_set
        def paused(previous,current):
            entered.set()
            if not finish.wait(2):
                raise Unavailable()
            original(previous,current)
        with patch.object(self.anchor,"compare_and_set",side_effect=paused):
            with ThreadPoolExecutor(max_workers=2) as pool:
                running=pool.submit(self.gate.resolve,**self.args)
                try:
                    self.assertTrue(entered.wait(2))
                    frozen=pool.submit(stop.freeze,self.freeze_request(151),151)
                    self.assertFalse(frozen.done())
                finally:
                    finish.set()
                self.assertEqual(running.result(timeout=3).get("pg-backup"),self.keys["pg-backup"])
                self.assertTrue(frozen.result(timeout=3)["frozen"])
        with self.assertRaises(Unavailable):
            self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})

    def test_emergency_request_bound_to_instance_and_cannot_repeat(self):
        from app.quality_custody_emergency import authorize_freeze
        stop,_=self.emergency_gate()
        request=authorize_freeze("0"*32,"credential-compromise",150,self.emergency_key)
        with self.assertRaises(Unavailable):
            stop.freeze(request,150)
        valid=self.freeze_request()
        stop.freeze(valid,150)
        with self.assertRaises(Unavailable):
            stop.freeze(valid,150)
        self.assertTrue(stop.inspect(self.genesis.instance)["frozen"])

    def test_emergency_frozen_record_tamper_denied(self):
        stop,_=self.emergency_gate()
        stop.freeze(self.freeze_request(),150)
        (stop.root/"frozen.json").write_bytes(b"{}")
        with self.assertRaises(Unavailable):
            stop.inspect(self.genesis.instance)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_emergency_authority_not_recovery_material(self):
        from app.quality_custody_emergency import EmergencyStop
        stop,audit=self.emergency_gate()
        replacement=EmergencyStop(stop.root,stop._key,self.registry_key,stop._anchor)
        gate=PersistentRecoveryGate(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                    admin_audit=audit,admin_keys=self.admin,emergency=replacement)
        with self.assertRaises(Unavailable):
            gate.resolve(**self.args)

    def test_emergency_active_repair_then_freeze(self):
        stop,audit=self.emergency_gate()
        plan=self.plan()
        self.assertFalse(self.apply(plan)["keys_released"])
        self.assertEqual(audit.inspect(self.genesis.instance)["events"],2)
        stop.freeze(self.freeze_request(152),152)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**{**self.args,"approvals":self.pair(152),"now":152})
        self.assertEqual(self.anchor.load().count,1)

    def versioned_gate(self):
        from app.quality_admin_repair_audit import AdminRepairAudit
        from app.quality_custody_emergency import EmergencyStop
        from app.quality_admin_credential_registry import AdminCredentialRegistry,AUTHORITIES
        for name in ("v-ledger","v-anchor","v-witness","v-audit","v-audit-anchor",
                     "v-stop","v-stop-anchor","v-registry","v-registry-anchor"):
            (self.root/name).mkdir(mode=0o700)
        self.path=self.root/"v-ledger"/"consumed.sqlite"
        self.anchor=FileAnchor(self.root/"v-anchor")
        self.witness=WitnessStore(self.root/"v-witness",self.witness_key)
        self.version_audit=AdminRepairAudit(self.root/"v-audit",secrets.token_bytes(32),FileAnchor(self.root/"v-audit-anchor"))
        self.emergency_key=secrets.token_bytes(32)
        self.version_stop=EmergencyStop(self.root/"v-stop",secrets.token_bytes(32),self.emergency_key,
                                         FileAnchor(self.root/"v-stop-anchor"))
        self.lifecycle_keys={r:secrets.token_bytes(32) for r in AUTHORITIES}
        self.registry=AdminCredentialRegistry(self.root/"v-registry",secrets.token_bytes(32),self.lifecycle_keys,
                                               FileAnchor(self.root/"v-registry-anchor"))
        self.genesis=initialize_ledger(self.path,self.ledger_key,self.anchor,witness=self.witness,
                                       admin_audit=self.version_audit,admin_keys=self.admin,emergency=self.version_stop,
                                       credential_registry=self.registry,credential_created=100)
        self.credential_checkpoint=self.registry.inspect(self.genesis.instance)["checkpoint"]
        self.gate=self.reopen_versioned()
        return self.registry

    def reopen_versioned(self,keys=None,checkpoint=None,**options):
        kwargs=dict(witness=self.witness,admin_audit=self.version_audit,admin_keys=self.admin if keys is None else keys,
                    emergency=self.version_stop,credential_registry=self.registry,
                    credential_checkpoint=self.credential_checkpoint if checkpoint is None else checkpoint)
        kwargs.update(options)
        return PersistentRecoveryGate(self.path,self.ledger_key,FileAnchor(self.anchor.root),**kwargs)

    def change_role(self,role,action,at,key=None):
        from app.quality_admin_credential_registry import approve_change,AUTHORITIES
        plan=self.registry.plan(self.genesis.instance,role,action,at,replacement_key=key)
        approvals=tuple(approve_change(r,self.lifecycle_keys[r],plan,at) for r in AUTHORITIES)
        return self.registry.apply(plan,approvals,at,replacement_key=key)

    def version_admins(self,plan,at,keys=None,checkpoint=None):
        keys=self.admin if keys is None else keys
        checkpoint=self.credential_checkpoint if checkpoint is None else checkpoint
        return tuple(approve_repair(r,keys[r],plan,at,credential_checkpoint=checkpoint) for r in ROLES)

    def test_versioned_profile_rotation_requires_new_role_and_checkpoint(self):
        self.versioned_gate()
        key=secrets.token_bytes(32)
        latest=self.change_role(ROLES[0],"rotate",149,key)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        wrong=self.reopen_versioned(checkpoint=latest)
        with self.assertRaises(Unavailable):
            wrong.resolve(**self.args)
        self.gate=self.reopen_versioned(keys={**self.admin,ROLES[0]:key},checkpoint=latest)
        self.gate.resolve(**self.args)
        self.assertEqual(self.anchor.load().count,1)

    def test_versioned_profile_revocation_blocks_until_replacement(self):
        self.versioned_gate()
        latest=self.change_role(ROLES[0],"revoke",148)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(checkpoint=latest).resolve(**self.args)
        key=secrets.token_bytes(32)
        current=self.change_role(ROLES[0],"rotate",149,key)
        self.reopen_versioned(keys={**self.admin,ROLES[0]:key},checkpoint=current).resolve(**self.args)
        self.assertEqual(self.anchor.load().count,1)

    def test_versioned_profile_omission_downgrade_and_missing_checkpoint(self):
        self.versioned_gate()
        omitted=self.reopen_versioned(credential_registry=None,credential_checkpoint=None)
        with self.assertRaises(Unavailable):
            omitted.resolve(**self.args)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(credential_checkpoint=None).resolve(**self.args)
        with sqlite3.connect(self.path) as db:
            db.execute("PRAGMA user_version=3")
        with self.assertRaises(Unavailable):
            omitted.resolve(**self.args)

    def test_versioned_repair_rejects_pre_rotation_approval_even_from_unchanged_role(self):
        self.versioned_gate()
        plan=self.plan()
        old=self.version_admins(plan,151)
        key=secrets.token_bytes(32)
        latest=self.change_role(ROLES[0],"rotate",152,key)
        with self.assertRaises(Unavailable):
            self.apply(plan,old,now=152)
        updated={**self.admin,ROLES[0]:key}
        self.gate=self.reopen_versioned(keys=updated,checkpoint=latest)
        new=self.version_admins(plan,153,keys=updated,checkpoint=latest)
        with self.assertRaises(Unavailable):
            self.apply(plan,(new[0],old[1]),now=153,keys=updated)
        with self.assertRaises(Unavailable):
            self.apply(plan,tuple(approve_repair(r,updated[r],plan,153) for r in ROLES),now=153,keys=updated)
        self.assertFalse(self.apply(plan,new,now=153,keys=updated)["keys_released"])
        self.assertEqual(self.version_audit.inspect(self.genesis.instance)["events"],2)
        self.gate.resolve(**{**self.args,"approvals":self.pair(154),"now":154})
        self.assertEqual(self.anchor.load().count,2)

    def test_versioned_emergency_freeze_survives_rotation(self):
        self.versioned_gate()
        self.version_stop.freeze(self.freeze_request(149),149)
        key=secrets.token_bytes(32)
        latest=self.change_role(ROLES[0],"rotate",149,key)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(keys={**self.admin,ROLES[0]:key},checkpoint=latest).resolve(**self.args)
        self.assertTrue(self.version_stop.inspect(self.genesis.instance)["frozen"])

    def test_versioned_registry_corruption_blocks_recovery(self):
        self.versioned_gate()
        (self.registry.root/"genesis.json").write_bytes(b"{}")
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)

    def test_versioned_registry_key_replacement_denied(self):
        from app.quality_admin_credential_registry import AdminCredentialRegistry
        self.versioned_gate()
        replacement=AdminCredentialRegistry(self.registry.root,secrets.token_bytes(32),self.lifecycle_keys,
                                              self.registry._anchor)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(credential_registry=replacement).resolve(**self.args)

    def test_versioned_rotation_serializes_inflight_custody_release(self):
        from concurrent.futures import ThreadPoolExecutor
        from threading import Event
        self.versioned_gate()
        entered,finish=Event(),Event()
        original=self.gate._anchor.compare_and_set
        key=secrets.token_bytes(32)
        def paused(previous,current):
            entered.set()
            if not finish.wait(2):
                raise Unavailable()
            original(previous,current)
        with patch.object(self.gate._anchor,"compare_and_set",side_effect=paused):
            with ThreadPoolExecutor(max_workers=2) as pool:
                running=pool.submit(self.gate.resolve,**self.args)
                try:
                    self.assertTrue(entered.wait(2))
                    changed=pool.submit(self.change_role,ROLES[0],"rotate",151,key)
                    self.assertFalse(changed.done())
                finally:
                    finish.set()
                running.result(timeout=3)
                latest=changed.result(timeout=3)
        fresh={**self.args,"approvals":self.pair(152),"now":152}
        with self.assertRaises(Unavailable):
            self.gate.resolve(**fresh)
        self.reopen_versioned(keys={**self.admin,ROLES[0]:key},checkpoint=latest).resolve(**fresh)
        self.assertEqual(self.anchor.load().count,2)

    def test_versioned_role_keys_cannot_replace_other_control_keys(self):
        self.versioned_gate()
        latest=self.change_role(ROLES[0],"rotate",149,self.witness_key)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(keys={**self.admin,ROLES[0]:self.witness_key},checkpoint=latest)
        self.assertEqual(self.anchor.load(),self.genesis)

    @unittest.skipUnless(__import__("sys").platform=="linux","Linux disposable process required")
    def test_versioned_lab_child_exit_rotation_repair_and_freeze(self):
        import multiprocessing
        from scripts.ci_quality_retention_joint_recovery import _interrupted_publication
        self.versioned_gate()
        child=multiprocessing.get_context("fork").Process(
            target=_interrupted_publication,
            args=(self.path,self.ledger_key,self.anchor.root,self.witness.root,self.witness_key,self.args,
                  self.version_audit,self.admin,self.version_stop,self.registry,self.credential_checkpoint))
        child.start()
        try:
            child.join(10)
            self.assertFalse(child.is_alive())
            self.assertEqual(child.exitcode,73)
        finally:
            if child.is_alive():
                child.kill()
                child.join()
            child.close()
        self.assertEqual(self.anchor.load(),self.genesis)
        with self.assertRaises(Unavailable):
            self.gate.resolve(**self.args)
        plan=inspect_repair(self.gate,self.witness)
        old=self.version_admins(plan,151)
        revoked=self.change_role(ROLES[0],"revoke",152)
        with self.assertRaises(Unavailable):
            self.reopen_versioned(checkpoint=revoked).resolve(**self.args)
        key=secrets.token_bytes(32)
        latest=self.change_role(ROLES[0],"rotate",153,key)
        updated={**self.admin,ROLES[0]:key}
        self.gate=self.reopen_versioned(keys=updated,checkpoint=latest)
        new=self.version_admins(plan,154,keys=updated,checkpoint=latest)
        with self.assertRaises(Unavailable):
            self.apply(plan,(new[0],old[1]),now=154,keys=updated)
        self.assertFalse(self.apply(plan,new,now=154,keys=updated)["keys_released"])
        self.gate.resolve(**{**self.args,"approvals":self.pair(155),"now":155})
        self.version_stop.freeze(self.freeze_request(156),156)
        again=secrets.token_bytes(32)
        checkpoint=self.change_role(ROLES[0],"rotate",157,again)
        frozen_gate=self.reopen_versioned(keys={**updated,ROLES[0]:again},checkpoint=checkpoint)
        with self.assertRaises(Unavailable):
            frozen_gate.resolve(**{**self.args,"approvals":self.pair(158),"now":158})
        self.assertEqual(self.anchor.load().count,2)
        self.assertEqual(self.version_audit.inspect(self.genesis.instance)["events"],2)
