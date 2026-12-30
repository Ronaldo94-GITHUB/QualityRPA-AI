# IND34-C3-B16 — operational evidence gate and staging prerequisites

This is an offline, fail-closed evaluator and CLI. It does not invoke GitHub,
provision a vault or approve deployment.

    python -m scripts.quality_operational_gate evidence-bundle.json

The trusted collector must obtain the exact candidate SHA, latest run attempt,
workflow identity (473805294), repository and branch from authenticated
GitHub Actions. Collect the two jobs from that exact attempt with their raw
run_id, run_attempt and head_sha, and all step outcomes. Collect the identity
job log for that same job, and include a SHA-256 digest of its exact UTF-8 text.
The expected bundle keys are expected_sha, observed_sha, run, jobs, identity_log
(head_sha, run_id, run_attempt, job_id, sha256, text) and external_evidence.
Do not put secrets or sensitive production records into evidence bundles.
The evaluator requires all named workflow steps to pass, each expected B15
case marker exactly once (69 prior actual B11 labels plus 15 B15 labels in
the source, 84 expected in total), the exact case count, and cleanup. Missing,
duplicate, altered, stale or unsuccessful evidence prevents review eligibility.
B15's expected marker set is a contract, not a claim of a completed run.

Twelve independent pre-staging controls must also have exact-candidate receipts:
external vault, non-exportable signing keys, human MFA/segregation, trusted
clock, independently administered external audit/witness/anchor, cross-host
recovery, incident drill, monitoring/alerts, credential rotation runbook,
dependency/secret assessment, privileged-threat assessment, and staging
isolation plan. The first eight require independent lab evidence; the last
four require independent review. Receipt fields: candidate_sha, scope,
status, artifact_sha256, reviewer, synthetic_only. Nothing in this pilot
provides those receipts by default.

The caller must verify reviewer identity/independence and artifact provenance.
The evidence digest checks integrity against the trusted collector, not
cryptographic remote attestation. A complete synthetic bundle yields only
HUMAN_REVIEW_REQUIRED; both staging deployment and production promotion
remain BLOCKED. CLI exits 2 for missing or invalid evidence, 0 only for human
review eligibility. Commercial acceptance of the 28 modules is a separate
gate (238 module controls and nine global controls). A real staging or
production release requires explicit authorization.
