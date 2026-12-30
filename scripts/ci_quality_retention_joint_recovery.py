"""IND34-C3-B2: paired cold PostgreSQL + encrypted SQLite recovery lab."""
import base64
from datetime import datetime, timezone
import hashlib
import json
import multiprocessing
import os
from pathlib import Path
import secrets
import sys
import tempfile

from app.identity import Unavailable
from app.identity_mfa import STEP,totp_at
from app.quality_retention_review import RetentionReviewStore,initialize_retention_review
from app.quality_retention_recovery import capture,seal
from app.quality_retention_backup import create_backup,write_bundle,read_bundle as read_identity_bundle,receipt_json as identity_receipt_json
from app.quality_retention_joint_recovery import observe,seal_joint,verify_pair,reconcile_joint
from app.secret_vault import KeyRing,key_id
from scripts.ci_postgres_rls import BOOTSTRAP,Lab,TOKEN,pg_binaries
from scripts.ci_quality_document_families import MIGRATIONS,create,decide,ident,tx
from scripts.ci_quality_signed_families import B2
from scripts.ci_quality_family_receipts import C2
from scripts.ci_quality_document_retention_inventory import C2A
from scripts.ci_quality_retention_review_postgres import C2B2
from scripts.ci_quality_document_recovery import tree_manifest,copy_verified,verify_tree,start_existing
from scripts.retention_inventory_reader import ROLES,RetentionSocketReader
from scripts import retention_pg_backup as pg_archive
from app import quality_recovery_key_lifecycle as lifecycle
from scripts.retention_custodian_process import request_approval,RecoveryGate
from app.quality_custody_ledger import FileAnchor,initialize_ledger,PersistentRecoveryGate
from app import quality_custody_repair as repair
from app.quality_admin_repair_audit import AdminRepairAudit
from app.quality_custody_emergency import EmergencyStop,authorize_freeze
from app.quality_admin_credential_registry import AdminCredentialRegistry,AUTHORITIES,approve_change


def manifest_digest(manifest):
    return hashlib.sha256(json.dumps(manifest,sort_keys=True,separators=(",",":")).encode("ascii")).hexdigest()


def _interrupted_publication(ledger_path,ledger_key,anchor_root,witness_root,witness_key,args,admin_journal=None,admin_keys=None,emergency=None,credential_registry=None,credential_checkpoint=None):
    """Child dies after SQLite commit and before external checkpoint publication."""
    anchor=FileAnchor(anchor_root)
    def interrupt(_previous,_current):
        os._exit(73)
    anchor.compare_and_set=interrupt
    gate=PersistentRecoveryGate(ledger_path,ledger_key,anchor,
                                witness=repair.WitnessStore(witness_root,witness_key),admin_audit=admin_journal,admin_keys=admin_keys,
                                emergency=emergency,credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
    gate.resolve(**args)
    os._exit(74)


def run(root,bins,*,encrypted=False,custody=False,persistent=False,admin_repair=False,audited_repair=False,versioned_repair=False):
    if versioned_repair and not audited_repair:
        raise RuntimeError("Versioned repair requires audited custody")
    if audited_repair and not admin_repair:
        raise RuntimeError("Audited repair requires administrative repair")
    if admin_repair and not persistent:
        raise RuntimeError("Administrative repair requires persistent custody")
    if persistent and not custody:
        raise RuntimeError("Persistent mode requires custody")
    if custody and not encrypted:
        raise RuntimeError("Custody requires encryption")
    prefix="IND34C3B15_" if versioned_repair else "IND34C3B11_" if audited_repair else "IND34C3B8_" if admin_repair else "IND34C3B6_" if persistent else ("IND34C3B5_" if custody else ("IND34C3B3_" if encrypted else "IND34C3B2_"))
    a,b="DEMO-A","DEMO-B"
    for name in ("source","restored","backup"):
        (root/name).mkdir(mode=0o700)
    source=Lab(root/"source",bins)
    restored=Lab(root/"restored",bins)
    backup=root/"backup"
    passed=0
    def check(label,ok):
        nonlocal passed
        if not ok:
            raise RuntimeError(prefix+label+" failed")
        passed+=1
        print(prefix+label+"=PASS",flush=True)
    def reject(label,fn):
        try:
            fn()
        except Unavailable:
            check(label,True)
        else:
            check(label,False)
    try:
        source.start()
        source.migrate()
        for flag,path in (*MIGRATIONS,("ind33b2b",B2),("ind33c2",C2),("ind34c2",C2A),("ind34c2b2",C2B2)):
            source.sql(BOOTSTRAP,f"SET qualityrpa.{flag}_disposable='yes';\n"+path.read_text())
        passwords={}
        def fixture(t,statement,expected):
            source.sql(BOOTSTRAP,tx(t,statement),expected=[expected])
        def hold(expected,state):
            return f"SELECT qrp_doc33.append_fixture_hold('{ident('R',1)}',{expected},'{state}')"
        def policy(expected,days):
            return f"SELECT qrp_doc33.append_fixture_policy({expected},{days},60,90)"
        for t,r in ROLES.items():
            password=secrets.token_urlsafe(32)
            if not TOKEN.fullmatch(password):
                raise RuntimeError("Invalid generated credential")
            passwords[r]=password
            source.credentials[r]=password
            source.sql(BOOTSTRAP,f"ALTER ROLE {r} LOGIN PASSWORD '{password}'; "
                       f"INSERT INTO qrp_private.retention_reader_registry(tenant_id,db_login) VALUES ('{t}','{r}');")
            fixture(t,create(1,1),"created")
            fixture(t,decide(1,1,"doc-reject",1,2),"committed")
            fixture(t,policy(0,30),"appended")
            fixture(t,hold(0,"clear"),"appended")
        reader=RetentionSocketReader(source.bins,source.socket,passwords)
        mfa,audit,vault,evidence_key,backup_key,joint_key=(secrets.token_bytes(32) for _ in range(6))
        if encrypted:
            pg_key,pair_key=secrets.token_bytes(32),secrets.token_bytes(32)
        ring=KeyRing([vault])
        identity=source.root/"identity.sqlite"
        anchor=initialize_retention_review(identity,mfa,ring,key_id(vault),audit)
        now=int(datetime(2027,4,1,tzinfo=timezone.utc).timestamp())
        store=RetentionReviewStore(identity,mfa,ring,audit,anchor,reader=reader,clock=lambda:now)
        store.register_tenant(a)
        def account(name,role):
            nonlocal now
            pw=secrets.token_urlsafe(32)
            e=store.provision(a,name,role,pw,("auditorias-qualidade",))
            seed=base64.b32decode(e.manual_seed)
            store.activate(a,name,pw,totp_at(seed,now//STEP))
            now+=STEP
            return store.login(a,name,pw,totp_at(seed,now//STEP)),seed
        author,_=account("DEMO-AUTHOR","analista")
        reviewer,seed=account("DEMO-REVIEWER","gestor")
        req=store.request_retention(author)
        store.inspect_retention(reviewer,req["intent"])
        # No independent writer process is running in this private lab.
        # Capture both stores at a quiescent logical cut, then stop PG.
        cutoff_time=now
        if custody:
            keymap={"audit-chain":audit,"audit-evidence":evidence_key,"joint-evidence":joint_key,
                    "package-binding":pair_key,"pg-backup":pg_key,"sqlite-backup":backup_key}
            registry_key=secrets.token_bytes(32)
            custody_keys={r:secrets.token_bytes(32) for r in lifecycle.CUSTODIANS}
            check("CONTROL_KEYS_SEPARATE",len({mfa,vault,registry_key,*custody_keys.values(),*keymap.values()})==11)
            registry=lifecycle.initialize(keymap,cutoff_time-1,cutoff_time+600,cutoff_time+86400,registry_key)
            material={(p,1):k for p,k in keymap.items()}
        cutoff=capture(identity,audit,store.checkpoint)
        old_pg=observe(reader)
        blob,receipt=create_backup(identity,cutoff.checkpoint,audit,backup_key)
        write_bundle(backup,blob,receipt)
        source.stop()
        check("SOURCE_QUIESCED",not source.running and not (source.data/"postmaster.pid").exists())
        manifest=tree_manifest(source.data)
        digest=manifest_digest(manifest)
        if encrypted:
            check("DISTINCT_KEYS",len({audit,evidence_key,backup_key,joint_key,pg_key,pair_key})==6)
            pg_blob,pg_receipt=pg_archive.create_pg_backup(source.data,pg_key)
            pg_archive.write_bundle(backup,pg_blob,pg_receipt)
            check("ENCRYPTED_PG_BACKUP_VERIFIED",pg_archive.read_bundle(backup,pg_receipt.snapshot_id)==(pg_blob,pg_receipt)
                  and pg_receipt.manifest_digest==digest and not (backup/"pgdata").exists())
            del pg_blob
        else:
            copy_verified(source.data,backup/"pgdata",manifest)
            check("COLD_BACKUP_VERIFIED",manifest_digest(tree_manifest(backup/"pgdata"))==digest)
        # Later commit deliberately absent from the paired backup.
        start_existing(source)
        now+=STEP
        accepted=store.decide_retention(reviewer,req["intent"],req["digest"],"accepted",True,totp_at(seed,now//STEP))
        check("POST_CUTOFF_MFA_ACCEPTANCE",accepted["state"]=="accepted" and not accepted["disposal_authorized"])
        fixture(a,policy(1,31),"appended")
        source.sql(BOOTSTRAP,tx(a,hold(1,"active")+"; "+hold(2,"clear")),expected=["appended","appended"])
        fixture(a,create(2,3),"created")
        later=store.request_retention(author)
        latest=capture(identity,audit,store.checkpoint,prior=cutoff.checkpoint)
        new_pg=observe(reader)
        evidence=seal(cutoff,latest,evidence_key)
        joint=seal_joint(receipt,evidence,digest,old_pg,new_pg,joint_key)
        check("SOURCE_TENANT_B_UNCHANGED",old_pg[1]==new_pg[1])
        check("SOURCE_TENANT_A_CHANGED",old_pg[0]!=new_pg[0])
        reject("WRITER_ENABLED_DENIED",lambda:reconcile_joint(backup,receipt,evidence,evidence.tag,joint,joint.tag,digest,
               reader,audit,evidence_key,backup_key,joint_key,writer_logins_disabled=False))
        source.stop()
        reject("MANIFEST_SUBSTITUTION_DENIED",lambda:verify_pair(receipt,evidence,joint,joint.tag,"0"*64,joint_key))
        reject("JOINT_TAG_SUBSTITUTION_DENIED",lambda:verify_pair(receipt,evidence,joint,"0"*64,digest,joint_key))
        if encrypted:
            package=pg_archive.package_tag(joint,pg_receipt,pair_key)
            verify_pair(receipt,evidence,joint,joint.tag,pg_receipt.manifest_digest,joint_key)
            reject("PACKAGE_TAG_SUBSTITUTION_DENIED",lambda:pg_archive.restore_pg(backup,restored.data,pg_receipt,joint,"0"*64,pg_key,pair_key))
            reject("WRONG_PG_KEY_DENIED",lambda:pg_archive.restore_pg(backup,restored.data,pg_receipt,joint,package,secrets.token_bytes(32),pair_key))
            check("FAILED_RESTORE_NO_DIRECTORY",not restored.data.exists())
            if custody:
                def package_digest(ir,pr):
                    raw=json.dumps([identity_receipt_json(ir),pg_archive.receipt_json(pr),evidence.tag,joint.tag,package],
                                   separators=(",",":")).encode("ascii")
                    return hashlib.sha256(raw).hexdigest()
                binding=lifecycle.bind_backup(registry,registry.tag,registry_key,package_digest(receipt,pg_receipt),cutoff_time)
                _,observed_ir=read_identity_bundle(backup,receipt.snapshot_id)
                _,observed_pr=pg_archive.read_bundle(backup,pg_receipt.snapshot_id)
                observed_digest=package_digest(observed_ir,observed_pr)
                check("EXACT_BACKUP_BINDING",binding.backup_digest==observed_digest)
                def approvals_for(reg,issued):
                    return tuple(request_approval(r,custody_keys[r],reg.tag,binding.tag,issued) for r in lifecycle.CUSTODIANS)
                stale=approvals_for(registry,now)
                new_pg_key=secrets.token_bytes(32)
                rotated=lifecycle.rotate(registry,registry.tag,registry_key,"pg-backup",new_pg_key,now+1,now+601,now+86401)
                material[("pg-backup",2)]=new_pg_key
                current_tag=rotated.tag
                # Round-trip metadata only, retaining the expected latest tag independently.
                rotated=lifecycle.parse_registry(lifecycle.registry_json(rotated))
                lifecycle.verify_registry(rotated,registry_key,current_tag)
                check("REGISTRY_ROTATED",rotated.prior_tag==registry.tag)
                now+=2
                approvals=approvals_for(rotated,now)
                check("TWO_SCOPED_CUSTODIAN_RESPONSES",tuple(a.role for a in approvals)==lifecycle.CUSTODIANS)
                args=dict(registry=rotated,expected_registry_tag=current_tag,registry_key=registry_key,binding=binding,
                          expected_binding_tag=binding.tag,approvals=approvals,custodian_keys=custody_keys,
                          material=material,now=now,observed_backup_digest=observed_digest)
                def resolve(**changes):
                    return lifecycle.resolve_recovery(**{**args,**changes})
                reject("STALE_REGISTRY_DENIED",lambda:resolve(registry=registry))
                reject("STALE_APPROVALS_DENIED",lambda:resolve(approvals=stale))
                reject("ONE_CUSTODIAN_DENIED",lambda:resolve(approvals=approvals[:1]))
                reject("WRONG_PACKAGE_DIGEST_DENIED",lambda:resolve(observed_backup_digest="0"*64))
                missing={k:v for k,v in material.items() if k!=("pg-backup",1)}
                reject("LOST_HISTORICAL_KEY_DENIED",lambda:resolve(material=missing))
                reject("EXPIRED_APPROVAL_DENIED",lambda:resolve(now=now+lifecycle.APPROVAL_TTL))
                if persistent:
                    ledger_root=root/"ledger"
                    anchor_root=root/"anchor"
                    ledger_root.mkdir(mode=0o700)
                    anchor_root.mkdir(mode=0o700)
                    ledger_path=ledger_root/"consumed.sqlite"
                    ledger_key=secrets.token_bytes(32)
                    external=FileAnchor(anchor_root)
                    witness=None
                    admin_journal=None
                    pinned_admin_keys=None
                    emergency=None
                    credential_registry=None
                    credential_checkpoint=None
                    if not audited_repair:
                        genesis=initialize_ledger(ledger_path,ledger_key,external)
                        check("LEDGER_GENESIS_EXTERNAL",external.load()==genesis)
                    expected_count=1
                    if admin_repair:
                        witness_root=root/"witness"
                        witness_root.mkdir(mode=0o700)
                        witness_key=secrets.token_bytes(32)
                        admin_keys={r:secrets.token_bytes(32) for r in repair.ROLES}
                        all_keys=[mfa,vault,registry_key,*custody_keys.values(),*material.values(),
                                  ledger_key,witness_key,*admin_keys.values()]
                        check("ADMIN_AND_WITNESS_KEYS_SEPARATE",len(set(all_keys))==len(all_keys))
                        witness=repair.WitnessStore(witness_root,witness_key)
                        if audited_repair:
                            journal_root=root/"admin-audit"
                            journal_anchor_root=root/"admin-audit-anchor"
                            journal_root.mkdir(mode=0o700)
                            journal_anchor_root.mkdir(mode=0o700)
                            journal_key=secrets.token_bytes(32)
                            check("AUDIT_KEY_SEPARATE",journal_key not in all_keys)
                            admin_journal=AdminRepairAudit(journal_root,journal_key,FileAnchor(journal_anchor_root))
                            pinned_admin_keys=admin_keys
                            if versioned_repair:
                                for name in ("emergency","emergency-anchor","admin-registry","admin-registry-anchor"):
                                    (root/name).mkdir(mode=0o700)
                                stop_key,stop_authority,lifecycle_key=(secrets.token_bytes(32) for _ in range(3))
                                lifecycle_authorities={r:secrets.token_bytes(32) for r in AUTHORITIES}
                                scoped_keys=[*all_keys,journal_key,stop_key,stop_authority,lifecycle_key,*lifecycle_authorities.values()]
                                check("ALL_VERSIONED_CONTROL_KEYS_SEPARATE",len(set(scoped_keys))==len(scoped_keys))
                                emergency=EmergencyStop(root/"emergency",stop_key,stop_authority,FileAnchor(root/"emergency-anchor"))
                                credential_registry=AdminCredentialRegistry(root/"admin-registry",lifecycle_key,
                                    lifecycle_authorities,FileAnchor(root/"admin-registry-anchor"))
                            genesis=initialize_ledger(ledger_path,ledger_key,external,witness=witness,
                                                      admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                                      credential_registry=credential_registry,
                                                      credential_created=cutoff_time-1 if versioned_repair else None)
                            if versioned_repair:
                                initial=credential_registry.inspect(genesis.instance)
                                credential_checkpoint=initial["checkpoint"]
                                check("LIFECYCLE_GENESIS_ACTIVE",initial["ready"] and credential_checkpoint.count==0)
                                check("EMERGENCY_GENESIS_ACTIVE",emergency.inspect(genesis.instance)["recovery_allowed"])
                                def change_role(role,action,at,new_key=None):
                                    lifecycle_plan=credential_registry.plan(genesis.instance,role,action,at,replacement_key=new_key)
                                    authorizations=tuple(approve_change(r,lifecycle_authorities[r],lifecycle_plan,at) for r in AUTHORITIES)
                                    return credential_registry.apply(lifecycle_plan,authorizations,at,replacement_key=new_key)
                            check("LEDGER_GENESIS_EXTERNAL",external.load()==genesis)
                            check("AUDIT_GENESIS_VERIFIED",admin_journal.inspect(genesis.instance)==
                                  dict(events=0,pending=False,last_completed_count=0))
                            omitted=PersistentRecoveryGate(ledger_path,ledger_key,external,witness=witness)
                            reject("MANDATORY_PROFILE_OMISSION_DENIED",lambda:omitted.resolve(**args))
                            check("OMISSION_NO_RESTORE_OR_CONSUMPTION",external.load()==genesis and not restored.data.exists())
                        interrupted_args=dict(args)
                        child=multiprocessing.get_context("fork").Process(
                            target=_interrupted_publication,
                            args=(ledger_path,ledger_key,anchor_root,witness_root,witness_key,interrupted_args,admin_journal,pinned_admin_keys,
                                  emergency,credential_registry,credential_checkpoint))
                        child.start()
                        try:
                            child.join(15)
                            if child.is_alive():
                                child.kill()
                                child.join()
                            check("CHILD_INTERRUPTED_AFTER_COMMIT",child.exitcode==73)
                        finally:
                            if child.is_alive():
                                child.kill()
                                child.join()
                            child.close()
                        check("ANCHOR_UNCHANGED_NO_RESTORE",external.load()==genesis and not restored.data.exists())
                        restarted=PersistentRecoveryGate(ledger_path,ledger_key,FileAnchor(anchor_root),witness=witness,
                                                         admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                                         credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
                        reject("MISMATCH_BLOCKS_RECOVERY",lambda:restarted.resolve(**interrupted_args))
                        ledger_before=ledger_path.read_bytes()
                        plan=repair.inspect_repair(restarted,witness)
                        check("READ_ONLY_WITNESSED_PLAN",plan.previous==genesis and plan.current.count==1
                              and ledger_path.read_bytes()==ledger_before and external.load()==genesis)
                        now+=1
                        admins=tuple(repair.approve_repair(r,admin_keys[r],plan,now,credential_checkpoint=credential_checkpoint) for r in repair.ROLES)
                        def apply_admin(approvals,at=None):
                            return repair.apply_repair(restarted,witness,plan,approvals,admin_keys,now if at is None else at)
                        reject("ONE_ADMIN_DENIED",lambda:apply_admin(admins[:1]))
                        reject("EXPIRED_ADMIN_DENIED",lambda:apply_admin(admins,now+repair.TTL))
                        if audited_repair:
                            alternative_keys={r:secrets.token_bytes(32) for r in repair.ROLES}
                            alternative_approvals=tuple(repair.approve_repair(r,alternative_keys[r],plan,now,credential_checkpoint=credential_checkpoint) for r in repair.ROLES)
                            reject("ALTERNATIVE_ADMIN_KEYS_DENIED",lambda:repair.apply_repair(
                                restarted,witness,plan,alternative_approvals,alternative_keys,now))
                            reject("OMITTED_PROFILE_REPAIR_ASSESSMENT_DENIED",lambda:repair.inspect_repair(omitted,witness))
                            check("DENIALS_NO_AUDIT_INTENT",admin_journal.inspect(genesis.instance)["events"]==0)
                        if versioned_repair:
                            previous_admins=admins
                            previous_gate=restarted
                            role=repair.ROLES[0]
                            now+=1
                            revoked_checkpoint=change_role(role,"revoke",now)
                            check("ADMIN_REVOCATION_PERSISTED",not credential_registry.inspect(genesis.instance)["ready"])
                            reject("STALE_GATE_REPAIR_DENIED",lambda:apply_admin(previous_admins))
                            revoked_gate=PersistentRecoveryGate(ledger_path,ledger_key,FileAnchor(anchor_root),witness=witness,
                                admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                credential_registry=credential_registry,credential_checkpoint=revoked_checkpoint)
                            reject("REVOKED_ROLE_REPAIR_DENIED",lambda:repair.apply_repair(
                                revoked_gate,witness,plan,previous_admins,admin_keys,now))
                            now+=1
                            replacement_key=secrets.token_bytes(32)
                            credential_checkpoint=change_role(role,"rotate",now,replacement_key)
                            admin_keys={**admin_keys,role:replacement_key}
                            pinned_admin_keys=admin_keys
                            restarted=PersistentRecoveryGate(ledger_path,ledger_key,FileAnchor(anchor_root),witness=witness,
                                admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
                            admins=tuple(repair.approve_repair(r,admin_keys[r],plan,now,
                                         credential_checkpoint=credential_checkpoint) for r in repair.ROLES)
                            check("ROTATED_ROLE_VERSION_ACTIVE",credential_registry.inspect(genesis.instance)["roles"][role]==
                                  dict(version=2,state="active"))
                            reject("PRE_ROTATION_APPROVAL_DENIED",lambda:apply_admin(previous_admins))
                            reject("MIXED_LIFECYCLE_APPROVALS_DENIED",lambda:apply_admin((admins[0],previous_admins[1])))
                            check("LIFECYCLE_DENIALS_NO_AUDIT_INTENT",admin_journal.inspect(genesis.instance)["events"]==0)
                        check("ADMIN_REJECTIONS_NO_ADVANCE",external.load()==genesis and not restored.data.exists())
                        outcome=apply_admin(admins)
                        check("FORWARD_ONLY_RECONCILIATION",external.load()==plan.current
                              and ledger_path.read_bytes()==ledger_before and outcome["anchor_advanced"]
                              and outcome["manual_review_required"])
                        check("REPAIR_NO_RELEASE_OR_REPLAY",not restored.data.exists()
                              and not any(outcome[k] for k in ("keys_released","automatic_replay","approval_reactivation","production")))
                        if audited_repair:
                            check("ANCHORED_ADMIN_INTENT_AND_COMPLETION",admin_journal.inspect(genesis.instance)==
                                  dict(events=2,pending=False,last_completed_count=1))
                        reject("REPAIR_PLAN_REPLAY_DENIED",lambda:apply_admin(admins))
                        reject("INTERRUPTED_APPROVALS_STILL_CONSUMED",lambda:restarted.resolve(**interrupted_args))
                        check("NO_RESTORE_BEFORE_FRESH_APPROVALS",not restored.data.exists() and external.load().count==1)
                        now+=1
                        approvals=approvals_for(rotated,now)
                        args.update(approvals=approvals,now=now)
                        expected_count=2
                        if versioned_repair:
                            reject("FRESH_PAIR_STALE_LIFECYCLE_GATE_DENIED",lambda:previous_gate.resolve(**args))
                        if audited_repair:
                            reject("FRESH_PAIR_WITHOUT_AUDIT_DENIED",lambda:omitted.resolve(**args))
                            check("FRESH_PAIR_STILL_UNUSED",external.load().count==1 and not restored.data.exists())
                    gate=PersistentRecoveryGate(ledger_path,ledger_key,external,witness=witness,
                                                admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                                credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
                    recovered=gate.resolve(**args)
                    check("LEDGER_EXTERNAL_COMMIT",external.load().count==expected_count)
                    # Fresh handle; no in-memory consumption state retained.
                    reopened=PersistentRecoveryGate(ledger_path,ledger_key,FileAnchor(anchor_root),witness=witness,
                                                    admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                                                    credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
                    reject("REOPENED_LEDGER_REPLAY_DENIED",lambda:reopened.resolve(**args))
                    new_security=request_approval("security",custody_keys["security"],rotated.tag,binding.tag,now+1)
                    reject("RECOMBINED_APPROVAL_DENIED",lambda:reopened.resolve(**{**args,"approvals":(approvals[0],new_security),"now":now+1}))
                    check("LEDGER_REJECTIONS_NO_APPEND",external.load().count==expected_count)
                    if audited_repair:
                        check("AUDIT_PRESERVED_AFTER_FRESH_RECOVERY",admin_journal.inspect(genesis.instance)==
                              dict(events=2,pending=False,last_completed_count=1))
                else:
                    gate=RecoveryGate()
                    recovered=gate.resolve(**args)
                    reject("SAME_APPROVALS_REPLAY_DENIED",lambda:gate.resolve(**args))
                check("HISTORICAL_KEY_VERSION_RESOLVED",lifecycle.fingerprint(recovered.get("pg-backup"))==binding.refs[lifecycle.PURPOSES.index("pg-backup")][2])
                # The restore path uses the resolved historical keys, not the newly active key.
                pg_key=recovered.get("pg-backup")
                pair_key=recovered.get("package-binding")
                audit=recovered.get("audit-chain")
                evidence_key=recovered.get("audit-evidence")
                backup_key=recovered.get("sqlite-backup")
                joint_key=recovered.get("joint-evidence")
            actual_digest=pg_archive.restore_pg(backup,restored.data,pg_receipt,joint,package,pg_key,pair_key)
            verify_tree(restored.data,manifest)
            check("DECRYPTED_PG_MANIFEST_VERIFIED",actual_digest==digest)
        else:
            verify_tree(backup/"pgdata",manifest)
            actual_digest=manifest_digest(tree_manifest(backup/"pgdata"))
            verify_pair(receipt,evidence,joint,joint.tag,actual_digest,joint_key)
            copy_verified(backup/"pgdata",restored.data,manifest)
        check("PAIRED_MANIFEST_AUTHENTICATED",True)
        restored.credentials=dict(source.credentials)
        start_existing(restored)
        check("PRIVATE_SOCKET_ONLY",restored.sql(BOOTSTRAP,"SELECT inet_server_addr() IS NULL AND current_setting('listen_addresses')='';")==["t"])
        restored.sql(BOOTSTRAP,"ALTER ROLE qrp_demo_a NOLOGIN; ALTER ROLE qrp_demo_b NOLOGIN; ALTER ROLE qrp_unmapped NOLOGIN;")
        disabled=restored.sql(BOOTSTRAP,"SELECT count(*) FROM pg_roles WHERE rolname IN ('qrp_demo_a','qrp_demo_b','qrp_unmapped') AND rolcanlogin;")==["0"]
        check("WRITER_LOGINS_DISABLED",disabled)
        check("NO_ACTIVE_SIGNING_KEYS",restored.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signing_keys WHERE key_state='active';")==["0"])
        rr=RetentionSocketReader(restored.bins,restored.socket,passwords)
        check("RESTORED_EXACT_INVENTORY",observe(rr)==old_pg)
        result=reconcile_joint(backup,receipt,evidence,evidence.tag,joint,joint.tag,actual_digest,rr,
                               audit,evidence_key,backup_key,joint_key,writer_logins_disabled=disabled)
        check("A_POST_CUTOFF_POLICY_HOLD_REVISION",result["tenants"][0]==(a,True,True,True))
        check("B_NO_CROSS_TENANT_CHANGE",result["tenants"][1]==(b,False,False,False))
        audit_rows={(t,i):s for t,i,s in result["audit_rows"]}
        check("POST_CUTOFF_DECISION_MISSING",audit_rows[(a,req["intent"])]=="decision_after_cutoff_missing")
        check("POST_CUTOFF_REQUEST_MISSING",audit_rows[(a,later["intent"])]=="request_after_cutoff_missing")
        check("NO_REPLAY_OR_REACTIVATION",result["manual_review_required"] and result["quarantine_removed"]
              and not any(result[k] for k in ("automatic_replay","approval_reactivation","session_reactivation","disposal_authorized","production")))
        check("CUTOFF_REVISIONS_PRESERVED",restored.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.revisions;")==["2"])
        check("CUTOFF_RECEIPTS_PRESERVED",restored.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.receipts;")==["2"])
        check("FORCED_RLS_PRESERVED",restored.sql(BOOTSTRAP,"SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='qrp_doc33' AND c.relname IN ('revisions','retention_policies','retention_holds') AND c.relrowsecurity AND c.relforcerowsecurity;")==["3"])
        if versioned_repair:
            now+=1
            frozen=emergency.freeze(authorize_freeze(genesis.instance,"credential-compromise",now,stop_authority),now)
            check("EMERGENCY_FREEZE_PERSISTED",frozen["frozen"] and not frozen["recovery_allowed"])
            fresh_args={**args,"approvals":approvals_for(rotated,now),"now":now}
            reject("FROZEN_POST_RESTORE_FRESH_PAIR_DENIED",lambda:reopened.resolve(**fresh_args))
            now+=1
            replacement_key=secrets.token_bytes(32)
            credential_checkpoint=change_role(repair.ROLES[0],"rotate",now,replacement_key)
            pinned_admin_keys={**pinned_admin_keys,repair.ROLES[0]:replacement_key}
            after_freeze=PersistentRecoveryGate(ledger_path,ledger_key,FileAnchor(anchor_root),witness=witness,
                admin_audit=admin_journal,admin_keys=pinned_admin_keys,emergency=emergency,
                credential_registry=credential_registry,credential_checkpoint=credential_checkpoint)
            reject("ROTATION_CANNOT_UNFREEZE",lambda:after_freeze.resolve(**{**fresh_args,"now":now}))
            check("FREEZE_NO_FURTHER_CONSUMPTION_OR_AUDIT_CHANGE",external.load().count==2
                  and admin_journal.inspect(genesis.instance)==dict(events=2,pending=False,last_completed_count=1)
                  and emergency.inspect(genesis.instance)["frozen"])
        if custody:
            revoked=lifecycle.revoke(rotated,current_tag,registry_key,"pg-backup",1,now+1)
            latest_tag=revoked.tag
            renewed=approvals_for(revoked,now+2)
            reject("REVOKED_KEY_DENIED_EVEN_WITH_DUAL_APPROVAL",lambda:resolve(registry=revoked,expected_registry_tag=latest_tag,
                   approvals=renewed,now=now+2))
            reject("PRE_REVOCATION_REGISTRY_REPLAY_DENIED",lambda:resolve(expected_registry_tag=latest_tag))
            check("RECOVERY_HISTORY_NO_REACTIVATION",not result["approval_reactivation"] and not result["session_reactivation"])
        print(prefix+"CASES="+str(passed),flush=True)
    finally:
        try:
            restored.stop()
        finally:
            source.stop()


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    if sys.argv[1:] not in ([],["--encrypted"],["--custody"],["--persistent-custody"],["--admin-repair"],["--audited-admin-repair"],["--versioned-admin-repair"]):
        raise RuntimeError("Unknown recovery mode")
    versioned_repair=sys.argv[1:]==["--versioned-admin-repair"]
    audited_repair=versioned_repair or sys.argv[1:]==["--audited-admin-repair"]
    admin_repair=audited_repair or sys.argv[1:]==["--admin-repair"]
    persistent=admin_repair or sys.argv[1:]==["--persistent-custody"]
    custody=persistent or sys.argv[1:]==["--custody"]
    encrypted=bool(sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="qrp34c3b15-" if versioned_repair else "qrp34c3b11-" if audited_repair else "qrp34c3b8-" if admin_repair else "qrp34c3b6-" if persistent else ("qrp34c3b5-" if custody else ("qrp34c3b3-" if encrypted else "qrp34c3b2-")),dir="/tmp") as tmp:
        run(Path(tmp),pg_binaries(),encrypted=encrypted,custody=custody,persistent=persistent,admin_repair=admin_repair,audited_repair=audited_repair,versioned_repair=versioned_repair)
    print(("IND34C3B15" if versioned_repair else "IND34C3B11" if audited_repair else "IND34C3B8" if admin_repair else "IND34C3B6" if persistent else ("IND34C3B5" if custody else ("IND34C3B3" if encrypted else "IND34C3B2")))+"_DISPOSABLE_CLUSTERS_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except Exception as exc:
        print("IND34C3 joint recovery failed: "+str(exc) if isinstance(exc,RuntimeError) else "IND34C3 joint recovery failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
