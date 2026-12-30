from copy import deepcopy
import hashlib
import unittest

from app.quality_operational_readiness import (
    evaluate,REPOSITORY,BRANCH,WORKFLOW_ID,WORKFLOW_PATH,IDENTITY_JOB,REQUIRED_STEPS,
    REQUIRED_CASES,EXTERNAL_CONTROLS,B15_STEP,
)

SHA="a"*40
TS="2026-12-30T14:20:00.0000000Z "
PREFIX="IND34C3B15_"


class OperationalReadinessTests(unittest.TestCase):
    def setUp(self):
        self.run=dict(id=101,run_attempt=2,workflow_id=WORKFLOW_ID,path=WORKFLOW_PATH,
                      repository={"full_name":REPOSITORY},head_branch=BRANCH,event="push",
                      head_sha=SHA,status="completed",conclusion="success")
        self.jobs=[dict(name=name,id=pos+201,run_id=101,run_attempt=2,head_sha=SHA,
                        status="completed",conclusion="success",
                        steps=[dict(name=step,status="completed",conclusion="success") for step in steps])
                   for pos,(name,steps) in enumerate(REQUIRED_STEPS.items())]
        identity=next(j for j in self.jobs if j["name"]==IDENTITY_JOB)
        self.log=dict(head_sha=SHA,run_id=101,run_attempt=2,job_id=identity["id"],sha256="",text="")
        self.set_log([f"{TS}{PREFIX}{name}=PASS" for name in sorted(REQUIRED_CASES)]+
                     [f"{TS}{PREFIX}CASES={len(REQUIRED_CASES)}",f"{TS}{PREFIX}DISPOSABLE_CLUSTERS_REMOVED=PASS"])
        self.external={name:dict(candidate_sha=SHA,scope=scope,status="PASS",artifact_sha256="b"*64,
                                 reviewer="independent synthetic reviewer",synthetic_only=True)
                       for name,scope in EXTERNAL_CONTROLS.items()}

    def set_log(self,lines):
        self.log["text"]="\n".join(lines)+"\n"
        self.log["sha256"]=hashlib.sha256(self.log["text"].encode()).hexdigest()

    def evaluate(self,**changes):
        return evaluate(**{**dict(expected_sha=SHA,observed_sha=SHA,run=self.run,jobs=self.jobs,
                                   identity_log=self.log,external_evidence=self.external),**changes})

    def assert_blocked(self,report):
        self.assertEqual(report.status,"BLOCKED")
        self.assertEqual(report.staging_deployment,"BLOCKED")
        self.assertEqual(report.production_promotion,"BLOCKED")

    def test_complete_evidence_only_human_review(self):
        report=self.evaluate()
        self.assertEqual(report.status,"HUMAN_REVIEW_REQUIRED")
        self.assertEqual((report.local_cases_observed,report.local_cases_required),(84,84))
        self.assertEqual((report.external_controls_passed,report.external_controls_required),(12,12))
        self.assertEqual(report.staging_deployment,"BLOCKED")
        self.assertEqual(report.production_promotion,"BLOCKED")

    def test_local_ci_does_not_prove_external_controls(self):
        report=self.evaluate(external_evidence={})
        self.assert_blocked(report)
        self.assertEqual((report.local_cases_observed,report.external_controls_passed),(84,0))

    def test_incomplete_case_even_with_correct_count(self):
        self.set_log(self.log["text"].splitlines()[1:])
        report=self.evaluate()
        self.assert_blocked(report)
        self.assertEqual(report.local_cases_observed,83)

    def test_duplicate_marker_fails(self):
        lines=self.log["text"].splitlines()
        self.set_log(lines+[lines[0]])
        self.assert_blocked(self.evaluate())

    def test_wrong_count_fails(self):
        self.set_log(self.log["text"].replace("CASES=84","CASES=85").splitlines())
        self.assert_blocked(self.evaluate())

    def test_failed_marker_and_missing_cleanup_fail(self):
        lines=self.log["text"].splitlines()
        for replacement in (lines[:-1],lines+[f"{TS}{PREFIX}UNEXPECTED=FAIL"]):
            with self.subTest(length=len(replacement)):
                self.set_log(replacement)
                self.assert_blocked(self.evaluate())

    def test_log_hash_mismatch_fails(self):
        self.log["text"]+="changed"
        self.assert_blocked(self.evaluate())

    def test_log_from_different_job_run_attempt_or_sha_fails(self):
        for field,value in (("job_id",999),("run_id",999),("run_attempt",1),("head_sha","c"*40)):
            with self.subTest(field=field):
                self.assert_blocked(self.evaluate(identity_log={**self.log,field:value}))

    def test_stale_candidate_workflow_or_scope_fails(self):
        self.assert_blocked(self.evaluate(observed_sha="c"*40))
        for field,value in (("head_sha","c"*40),("head_branch","main"),("workflow_id",1),("event","workflow_dispatch"),
                            ("status","in_progress"),("repository",{"full_name":"other/repository"})):
            with self.subTest(field=field):
                self.assert_blocked(self.evaluate(run={**self.run,field:value}))

    def test_required_step_not_successful_fails(self):
        identity=next(j for j in self.jobs if j["name"]==IDENTITY_JOB)
        step=next(s for s in identity["steps"] if s["name"]==B15_STEP)
        step["conclusion"]="skipped"
        self.assert_blocked(self.evaluate())

    def test_extra_unsuccessful_step_fails(self):
        self.jobs[0]["steps"].append(dict(name="extra",status="completed",conclusion="failure"))
        self.assert_blocked(self.evaluate())

    def test_job_attempt_or_duplicate_identity_fails(self):
        jobs=deepcopy(self.jobs)
        jobs[0]["run_attempt"]=1
        self.assert_blocked(self.evaluate(jobs=jobs))
        jobs=deepcopy(self.jobs)
        jobs[1]["id"]=jobs[0]["id"]
        self.assert_blocked(self.evaluate(jobs=jobs))

    def test_external_stale_scope_or_non_synthetic_receipt_fails(self):
        name=next(iter(self.external))
        for field,value in (("candidate_sha","c"*40),("scope","other"),("synthetic_only",False),("reviewer","")):
            external=deepcopy(self.external)
            external[name][field]=value
            with self.subTest(field=field):
                result=self.evaluate(external_evidence=external)
                self.assert_blocked(result)
                self.assertEqual(result.external_controls_passed,11)

    def test_invalid_input_never_unlocks(self):
        for change in ({"run":None},{"jobs":[]},{"identity_log":None},{"external_evidence":None}):
            with self.subTest(change=change):
                self.assert_blocked(self.evaluate(**change))

    def test_cli_complete_and_missing_external_evidence(self):
        import json
        from pathlib import Path
        import subprocess
        import sys
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"bundle.json"
            bundle=dict(expected_sha=SHA,observed_sha=SHA,run=self.run,jobs=self.jobs,
                        identity_log=self.log,external_evidence=self.external)
            for external,code in ((self.external,0),({},2)):
                bundle["external_evidence"]=external
                path.write_text(json.dumps(bundle))
                result=subprocess.run([sys.executable,"-m","scripts.quality_operational_gate",str(path)],
                                      capture_output=True,text=True,timeout=10)
                self.assertEqual(result.returncode,code)
                self.assertEqual(json.loads(result.stdout)["staging_deployment"],"BLOCKED")

    def test_cli_duplicate_bundle_keys_denied(self):
        import json
        from pathlib import Path
        import subprocess
        import sys
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as tmp:
            path=Path(tmp)/"bundle.json"
            path.write_text('{"expected_sha":"a","expected_sha":"b"}')
            result=subprocess.run([sys.executable,"-m","scripts.quality_operational_gate",str(path)],
                                  capture_output=True,text=True,timeout=10)
            self.assertEqual(result.returncode,2)
            self.assertEqual(json.loads(result.stdout)["production_promotion"],"BLOCKED")
