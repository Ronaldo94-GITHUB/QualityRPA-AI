"""IND34-B2: independently sealed recovery inventory and real restore comparison."""
from dataclasses import replace
import os
from pathlib import Path
import secrets
import sys
import tempfile

from app.identity import Unavailable
from app.quality_document_reconciliation import receipt_digest
from app.quality_document_recovery_plan import Observation,KeyState,Snapshot,seal,compare
from scripts.ci_postgres_rls import BOOTSTRAP,pg_binaries
from scripts.ci_quality_document_recovery import run


class Observer:
    def __init__(self):
        self.key=secrets.token_bytes(32)
        self.passed=0

    def check(self,label,ok):
        if not ok:
            raise RuntimeError("IND34B2_"+label+" failed")
        self.passed+=1
        print("IND34B2_"+label+"=PASS",flush=True)

    def reject(self,label,action):
        try:
            action()
        except Unavailable:
            self.check(label,True)
        else:
            self.check(label,False)

    def observations(self,reader):
        out=[]
        for tenant,intent in self.subjects:
            r=reader.read_receipt(tenant,intent)
            digest=None if r is None else receipt_digest(r,r.review)
            out.append(Observation(tenant,intent,digest))
        return tuple(out)

    def keys(self,lab):
        rows=lab.sql(BOOTSTRAP,"SELECT tenant_id,key_version,key_state FROM qrp_doc33.signing_keys ORDER BY tenant_id,key_version;")
        return tuple(KeyState(t,int(v),s) for t,v,s in (row.split("|") for row in rows))

    def capture_cutoff(self,lab,reader,checkpoint,before,after):
        self.before,self.after=before,after
        self.subjects=tuple(sorted((t,i) for t in ("DEMO-A","DEMO-B") for i in (before,after)))
        self.cutoff=Snapshot(checkpoint,self.observations(reader),self.keys(lab))
        self.check("CUTOFF_TWO_CONFIRMED",sum(o.digest is not None for o in self.cutoff.receipts)==2)

    def capture_latest(self,lab,reader,checkpoint):
        # Explicit synthetic post-cutoff rotation and revocation. No key is
        # copied to the recovery inventory, only version and lifecycle state.
        new=secrets.token_bytes(32)
        lab.sql(BOOTSTRAP,f"SELECT qrp_doc33.rotate_key('DEMO-A',1,decode('{new.hex()}','hex'));",expected=["2"])
        lab.sql(BOOTSTRAP,"SELECT qrp_doc33.revoke_key('DEMO-A',2);",expected=["t"])
        self.latest=Snapshot(checkpoint,self.observations(reader),self.keys(lab))
        self.evidence=seal(self.cutoff,self.latest,self.key)
        self.expected_tag=self.evidence.tag
        self.check("LATEST_THREE_CONFIRMED",sum(o.digest is not None for o in self.latest.receipts)==3)
        self.check("LATEST_KEY_VERSION_REVOKED",KeyState("DEMO-A",2,"revoked") in self.latest.keys)

    def compare_restored(self,lab,reader):
        found=self.observations(reader)
        keys=self.keys(lab)
        disabled=lab.sql(BOOTSTRAP,"SELECT count(*) FROM pg_roles WHERE rolname IN ('qrp_demo_a','qrp_demo_b') AND rolcanlogin;")==["0"]
        result=compare(self.evidence,self.key,self.expected_tag,found,keys,writer_logins_disabled=disabled)
        rows={(t,i):s for t,i,s in result["rows"]}
        self.check("A_PRE_CUTOFF_PRESERVED",rows[("DEMO-A",self.before)]=="preserved")
        self.check("B_SAME_INTENT_PRESERVED",rows[("DEMO-B",self.before)]=="preserved")
        self.check("A_POST_CUTOFF_MISSING",rows[("DEMO-A",self.after)]=="confirmed_after_cutoff_missing")
        self.check("B_NEVER_OBSERVED",rows[("DEMO-B",self.after)]=="not_observed")
        self.check("KEY_HISTORY_GAP_DETECTED",("DEMO-A",2,"revoked",None) in result["key_history_gaps"])
        self.check("QUARANTINE_PRESERVED",disabled and not any(k.state=="active" for k in keys))
        self.check("NO_REACTIVATION_OR_REPLAY",result["manual_review_required"] and not result["automatic_replay"] and not result["writer_reactivation"])
        self.reject("OLD_EXPECTED_TAG_DENIED",lambda:compare(self.evidence,self.key,"0"*64,found,keys,writer_logins_disabled=True))
        self.reject("TAMPERED_EVIDENCE_DENIED",lambda:compare(replace(self.evidence,tag="0"*64),self.key,self.expected_tag,found,keys,writer_logins_disabled=True))
        self.reject("WRITER_ENABLED_DENIED",lambda:compare(self.evidence,self.key,self.expected_tag,found,keys,writer_logins_disabled=False))
        self.reject("INCOMPLETE_INVENTORY_DENIED",lambda:compare(self.evidence,self.key,self.expected_tag,found[:-1],keys,writer_logins_disabled=True))
        changed=tuple(replace(r,digest="f"*64) if r.tenant=="DEMO-A" and r.intent==self.before else r for r in found)
        abnormal=compare(self.evidence,self.key,self.expected_tag,changed,keys,writer_logins_disabled=True)
        self.check("CHANGED_RECEIPT_CLASSIFIED",("DEMO-A",self.before,"unexpected_or_changed") in abnormal["rows"])
        self.check("NO_DATABASE_WRITES",lab.sql(BOOTSTRAP,"SELECT count(*) FROM qrp_doc33.signed_receipts;")==["2"])
        print("IND34B2_CASES="+str(self.passed),flush=True)
        print("IND34B2_REPLAY_AUTHORIZED=NO",flush=True)


def main():
    if sys.platform!="linux" or os.geteuid()==0:
        raise RuntimeError("Linux non-root disposable runner required")
    with tempfile.TemporaryDirectory(prefix="qrp34b2-",dir="/tmp") as tmp:
        run(Path(tmp),pg_binaries(),observer=Observer())
    print("IND34B2_DISPOSABLE_CLUSTERS_REMOVED=PASS")
    print("STAGING_DEPLOYMENT=BLOCKED\nPRODUCTION_PROMOTION=BLOCKED")


if __name__=="__main__":
    try:
        main()
    except RuntimeError as exc:
        print("IND34B2 failed: "+str(exc),file=sys.stderr)
        sys.exit(1)
    except Exception as exc:
        print("IND34B2 failed: "+type(exc).__name__,file=sys.stderr)
        sys.exit(1)
