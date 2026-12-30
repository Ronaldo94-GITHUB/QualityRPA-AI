import copy
import unittest
from app.security_evidence import reconcile, inventory_digest, SCOPE, review_candidate
from scripts.ci_supply_chain import inventory
from scripts.local_security_audit import scanner_evidence

HEAD = "a"*40
class Package:
    def __init__(self, name, version):
        self.metadata = {"Name": name}
        self.version = version
        self.requires = []
    def read_text(self, _):
        return None

class ReconciliationTest(unittest.TestCase):
    def setUp(self):
        common = [Package("fastapi","1.0"), Package("packaging","2.0")]
        win = inventory(common+[Package("colorama","0.4.6")], {"fastapi":"1.0"}, HEAD)
        linux = inventory(common, {"fastapi":"1.0"}, HEAD)
        static = {"head":HEAD,"scope":SCOPE,"status":"PASS","findings":[],"files_scanned":1,
                  "source_manifest":[{"file":"app/a.py","sha256":"b"*64,"python_source_sha256":"c"*64}]}
        scanner = scanner_evidence(HEAD, {"fastapi":"1.0","packaging":"2.0","colorama":"0.4.6"},
                                  {"status":"PASS","findings":[],"packages_scanned":3},
                                  {"status":"PASS","findings":[],"tracked_files":15},
                                  {"status":"PASS","findings":[]}, True)
        self.data = dict(expected_sha=HEAD,windows_bom=win,linux_bom=linux,
                         windows_static=copy.deepcopy(static),linux_static=copy.deepcopy(static),scanner=scanner)

    def blocked(self, reason):
        report = reconcile(**self.data)
        self.assertEqual(report.status, "BLOCKED")
        self.assertIn(reason, report.reasons)
        self.assertEqual(report.production_promotion, "BLOCKED")
        self.assertEqual(report.staging_deployment, "BLOCKED")

    def test_clean_requires_human_review(self):
        result=reconcile(**self.data)
        self.assertEqual(result.status,"HUMAN_REVIEW_REQUIRED")
        self.assertEqual(result.production_promotion,"BLOCKED")
        self.assertEqual(result.staging_deployment,"BLOCKED")

    def test_raw_line_endings_may_differ(self):
        self.data["windows_static"]["source_manifest"][0]["sha256"]="d"*64
        self.assertEqual(reconcile(**self.data).status,"HUMAN_REVIEW_REQUIRED")

    def test_canonical_source_drift(self):
        self.data["windows_static"]["source_manifest"][0]["python_source_sha256"]="d"*64
        self.blocked("PLATFORM_SOURCE_DRIFT")

    def test_missing_source(self):
        self.data["windows_static"]["source_manifest"]=[]
        self.blocked("STATIC_INVALID_OR_STALE")

    def test_static_found_issue(self):
        self.data["linux_static"]["findings"]=[{"rule":"example"}]
        self.blocked("STATIC_INVALID_OR_STALE")

    def test_duplicate_manifest(self):
        self.data["linux_static"]["source_manifest"]*=2
        self.data["linux_static"]["files_scanned"]=2
        self.blocked("STATIC_INVALID_OR_STALE")

    def test_static_stale(self):
        self.data["windows_static"]["head"]="b"*40
        self.blocked("STATIC_INVALID_OR_STALE")

    def test_sbom_stale(self):
        self.data["windows_bom"]["metadata"]["component"]["version"]="b"*40
        self.blocked("SBOM_INVALID_OR_STALE")

    def test_bom_graph_unknown_edge(self):
        self.data["linux_bom"]["dependencies"][0]["dependsOn"]=["not-a-component"]
        self.blocked("SBOM_INVALID_OR_STALE")

    def test_bom_duplicate_component(self):
        self.data["windows_bom"]["components"].append(self.data["windows_bom"]["components"][0])
        self.blocked("SBOM_INVALID_OR_STALE")

    def test_platform_version_drift(self):
        self.data["linux_bom"]=inventory([Package("fastapi","1.1"),Package("packaging","2.0")],{"fastapi":"1.1"},HEAD)
        self.blocked("PLATFORM_INVENTORY_DRIFT")

    def test_unexpected_platform_package(self):
        self.data["windows_bom"]=inventory([Package("fastapi","1.0"),Package("packaging","2.0"),Package("extra","1")],{"fastapi":"1.0"},HEAD)
        self.blocked("PLATFORM_INVENTORY_DRIFT")

    def test_missing_scanner(self):
        self.data["scanner"]=None
        self.blocked("SCANNER_MISSING_OR_STALE")

    def test_scan_stale(self):
        self.data["scanner"]["head"]="b"*40
        self.blocked("SCANNER_MISSING_OR_STALE")

    def test_scanner_inventory_different(self):
        self.data["scanner"]["inventory_sha256"]="d"*64
        self.blocked("SCANNER_INVENTORY_MISMATCH")

    def test_scanner_coverage_missing(self):
        self.data["scanner"]["dependency_audit"]["packages_scanned"]=2
        self.blocked("SCANNER_COVERAGE_MISMATCH")

    def test_current_secret_findings(self):
        self.data["scanner"]["tracked_snapshot"]["findings"]=1
        self.blocked("TRACKED_SECRET_SCAN_NOT_CLEAN")

    def test_historical_findings_block(self):
        self.data["scanner"]["reachable_git_history"].update(status="REVIEW_REQUIRED",findings=1)
        self.blocked("HISTORICAL_SECRET_SCAN_NOT_CLEAN")

    def test_dependency_incomplete(self):
        self.data["scanner"]["dependency_audit"]["status"]="INCOMPLETE"
        self.blocked("DEPENDENCY_SCAN_NOT_CLEAN")

    def test_repository_changed(self):
        self.data["scanner"]["project_unchanged"]=False
        self.blocked("SCANNER_SCOPE_INVALID")

    def test_bool_count_not_integer(self):
        self.data["scanner"]["dependency_audit"]["findings"]=False
        self.blocked("DEPENDENCY_SCAN_NOT_CLEAN")

    def test_inventory_digest_matches_scanner(self):
        self.assertEqual(self.data["scanner"]["inventory_sha256"],inventory_digest({"colorama":"0.4.6","packaging":"2.0","fastapi":"1.0"}))

    def combined(self, failed=False):
        from app.security_release_gate import REPOSITORY, WORKFLOW_ID, CANDIDATE_REF, _REQUIRED
        ci = dict(expected_sha=HEAD, observed_sha=HEAD, repository=REPOSITORY,
                  ref=CANDIDATE_REF, event="push",
                  run=dict(id=17, workflow_id=WORKFLOW_ID, status="completed",
                           head_sha=HEAD, head_branch=CANDIDATE_REF.removeprefix("refs/heads/"), event="push",
                           conclusion="failure" if failed else "success"),
                  jobs=[dict(name=name, id=i, run_id=17, status="completed",
                             conclusion="success",
                             steps=[dict(name=step, status="completed", conclusion="success")
                                    for step in steps])
                        for i, (name, steps) in enumerate(_REQUIRED.items(), 1)])
        return review_candidate(ci=ci, **{k:v for k,v in self.data.items() if k!="expected_sha"})

    def test_combined_gate_clean_review_only(self):
        result=self.combined()
        self.assertEqual(result.status,"HUMAN_REVIEW_REQUIRED")
        self.assertEqual(result.production_promotion,"BLOCKED")

    def test_combined_gate_ci_failure_blocks_clean_evidence(self):
        result=self.combined(failed=True)
        self.assertEqual(result.status,"BLOCKED")
        self.assertIn("CI_RUN_NOT_SUCCESSFUL",result.reasons)

    def test_combined_gate_history_blocks_green_ci(self):
        self.data["scanner"]["reachable_git_history"].update(status="REVIEW_REQUIRED",findings=1)
        result=self.combined()
        self.assertEqual(result.status,"BLOCKED")
        self.assertIn("HISTORICAL_SECRET_SCAN_NOT_CLEAN",result.reasons)

    def test_scanner_summary_never_emits_raw_findings(self):
        report=scanner_evidence(HEAD, {"fastapi":"1.0"},
            {"status":"REVIEW_REQUIRED","findings":[{"secret":"private-marker"}],"packages_scanned":1},
            {"status":"PASS","findings":[],"tracked_files":1},{"status":"PASS","findings":[]},True)
        self.assertNotIn("private-marker",str(report))
        self.assertEqual(report["dependency_audit"]["findings"],1)

if __name__=="__main__":
    unittest.main()
