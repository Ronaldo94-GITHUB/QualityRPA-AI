import copy
import unittest
from app.security_release_gate import (
    evaluate, REPOSITORY, WORKFLOW_ID, CANDIDATE_REF, IND31_REF, _REQUIRED, _SCANNER,
)

SHA = "a" * 40


class SecurityReleaseGateTest(unittest.TestCase):
    def setUp(self):
        self.data = dict(expected_sha=SHA, observed_sha=SHA, repository=REPOSITORY,
                         ref=CANDIDATE_REF, event="push",
                         run=dict(id=17, workflow_id=WORKFLOW_ID, status="completed",
                                  head_sha=SHA, head_branch=CANDIDATE_REF.removeprefix("refs/heads/"), event="push",
                                  conclusion="success"),
                         jobs=[dict(name=name, id=i, run_id=17, status="completed",
                                    conclusion="success",
                                    steps=[dict(name=step, status="completed",
                                                conclusion="success") for step in steps])
                               for i, (name, steps) in enumerate(_REQUIRED.items(), 1)])

    def check_block(self, reason):
        report = evaluate(**self.data)
        self.assertEqual(report.status, "BLOCKED")
        self.assertIn(reason, report.reasons)
        self.assertEqual(report.production_promotion, "BLOCKED")
        self.assertEqual(report.staging_deployment, "BLOCKED")

    def test_green_is_review_only(self):
        report = evaluate(**self.data)
        self.assertEqual(report.status, "HUMAN_REVIEW_REQUIRED")
        self.assertFalse(report.reasons)
        self.assertEqual(report.production_promotion, "BLOCKED")
        self.assertEqual(report.staging_deployment, "BLOCKED")

    def test_sha_mismatch(self):
        self.data["observed_sha"] = "b" * 40
        self.check_block("CANDIDATE_SHA_MISMATCH")

    def test_short_sha(self):
        self.data.update(expected_sha="abcdef", observed_sha="abcdef")
        self.check_block("CANDIDATE_SHA_MISMATCH")

    def test_wrong_repo(self):
        self.data["repository"] = "another/repo"
        self.check_block("CANDIDATE_SCOPE_MISMATCH")

    def test_wrong_branch(self):
        self.data["ref"] = "refs/heads/development/qualityrpa-v3"
        self.check_block("CANDIDATE_SCOPE_MISMATCH")

    def test_ind31_requires_explicit_expected_ref(self):
        self.data["ref"] = IND31_REF
        self.data["run"]["head_branch"] = IND31_REF.removeprefix("refs/heads/")
        self.check_block("CANDIDATE_SCOPE_MISMATCH")
        self.data["expected_ref"] = IND31_REF
        self.assertEqual(evaluate(**self.data).status, "HUMAN_REVIEW_REQUIRED")

    def test_ind31_cannot_skip_scanner(self):
        self.data.update(ref=IND31_REF, expected_ref=IND31_REF)
        self.data["run"]["head_branch"] = IND31_REF.removeprefix("refs/heads/")
        step = next(s for s in self.data["jobs"][0]["steps"] if s["name"] == _SCANNER)
        step["conclusion"] = "skipped"
        self.check_block("SECRET_DEPENDENCY_SCAN_NOT_SUCCESSFUL")

    def test_unreviewed_expected_ref(self):
        self.data.update(ref="refs/heads/main", expected_ref="refs/heads/main")
        self.data["run"]["head_branch"] = "main"
        self.check_block("CANDIDATE_SCOPE_MISMATCH")

    def test_run_head_mismatch(self):
        self.data["run"]["head_sha"] = "b" * 40
        self.check_block("CI_RUN_CANDIDATE_MISMATCH")

    def test_run_branch_mismatch(self):
        self.data["run"]["head_branch"] = "main"
        self.check_block("CI_RUN_CANDIDATE_MISMATCH")

    def test_run_event_mismatch(self):
        self.data["run"]["event"] = "workflow_dispatch"
        self.check_block("CI_RUN_CANDIDATE_MISMATCH")

    def test_missing_run_head_metadata(self):
        del self.data["run"]["head_sha"]
        self.check_block("CI_RUN_CANDIDATE_MISMATCH")

    def test_wrong_event(self):
        self.data["event"] = "pull_request_target"
        self.check_block("CANDIDATE_SCOPE_MISMATCH")

    def test_no_run(self):
        self.data["run"] = None
        self.check_block("CI_RUN_MISSING")

    def test_wrong_workflow(self):
        self.data["run"]["workflow_id"] = 9
        self.check_block("CI_WORKFLOW_MISMATCH")

    def test_bool_run_id(self):
        self.data["run"]["id"] = True
        self.check_block("CI_WORKFLOW_MISMATCH")

    def test_run_pending(self):
        self.data["run"].update(status="in_progress", conclusion=None)
        self.check_block("CI_RUN_NOT_SUCCESSFUL")

    def test_missing_job(self):
        self.data["jobs"].pop()
        self.check_block("JOB_3_MISSING")

    def test_duplicate_job(self):
        self.data["jobs"].append(copy.deepcopy(self.data["jobs"][0]))
        self.check_block("CI_JOB_LIST_INVALID")

    def test_extra_job(self):
        self.data["jobs"].append(dict(name="Unreviewed deployment"))
        self.check_block("CI_JOB_SET_MISMATCH")

    def test_mixed_run(self):
        self.data["jobs"][0]["run_id"] = 18
        self.check_block("JOB_1_IDENTITY_INVALID")

    def test_duplicate_job_id(self):
        self.data["jobs"][1]["id"] = self.data["jobs"][0]["id"]
        self.check_block("JOB_2_IDENTITY_INVALID")

    def test_failed_job(self):
        self.data["jobs"][0]["conclusion"] = "failure"
        self.check_block("JOB_1_NOT_SUCCESSFUL")

    def test_scanner_skipped(self):
        step = next(s for s in self.data["jobs"][0]["steps"] if s["name"] == _SCANNER)
        step["conclusion"] = "skipped"
        self.check_block("SECRET_DEPENDENCY_SCAN_NOT_SUCCESSFUL")

    def test_scanner_missing(self):
        self.data["jobs"][0]["steps"] = [s for s in self.data["jobs"][0]["steps"] if s["name"] != _SCANNER]
        self.check_block("SECRET_DEPENDENCY_SCAN_NOT_SUCCESSFUL")

    def test_duplicate_step(self):
        self.data["jobs"][0]["steps"].append(copy.deepcopy(self.data["jobs"][0]["steps"][0]))
        self.check_block("JOB_1_STEPS_INVALID")

    def test_failed_extra_step(self):
        self.data["jobs"][0]["steps"].append(dict(name="post-step", status="completed", conclusion="failure"))
        self.check_block("JOB_1_UNSUCCESSFUL_STEP")

    def test_missing_candidate_regression(self):
        self.data["jobs"][1]["steps"] = [
            s for s in self.data["jobs"][1]["steps"] if s["name"] != "IND27-30 integrated security candidate"]
        self.check_block("JOB_2_STEP_7_NOT_SUCCESSFUL")

    def test_supply_chain_required(self):
        self.data["jobs"][0]["steps"] = [
            s for s in self.data["jobs"][0]["steps"] if s["name"] != "IND30-B SBOM and targeted static policy"]
        self.check_block("JOB_1_STEP_16_NOT_SUCCESSFUL")

    def test_linux_scanner_skipped_expected(self):
        self.data["jobs"][1]["steps"].append(dict(name=_SCANNER, status="completed", conclusion="skipped"))
        self.assertEqual(evaluate(**self.data).status, "HUMAN_REVIEW_REQUIRED")

    def test_malformed_job_steps(self):
        self.data["jobs"][0]["steps"] = [None]
        self.check_block("JOB_1_STEPS_INVALID")

    def test_reasons_never_echo_untrusted_name(self):
        self.data["jobs"].append(dict(name="sensitive synthetic marker"))
        self.assertNotIn("sensitive synthetic marker", repr(evaluate(**self.data)))


if __name__ == "__main__":
    unittest.main()
