# B19-H — same-head laboratory reconciliation

The candidate is based on B19-G (5bab7d6beaa9f828d7283632d3eb1412f0d91dfc). B19-E R1, B19-F and B19-G evidence is not interchangeable: each is valid only on the head on which the actions ran.

## Previously verified GitHub Actions results

| Run | Head | Workflow | Conclusion |
| --- | --- | --- | --- |
| [53160607059](https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/53160607059) | `1d201f09fa42ba5c6002b3ff992ee560cb1cb467` | qualityrpa-b19b-linux-server.yml | success |
| [53160607039](https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/53160607039) | `1d201f09fa42ba5c6002b3ff992ee560cb1cb467` | qualityrpa-ind32-local.yml | success |
| [53160607246](https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/53160607246) | `1d201f09fa42ba5c6002b3ff992ee560cb1cb467` | qualityrpa-b19d-audit.yml | failure |
| [53161254220](https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/53161254220) | `63a66e9c79328fcea46ed7133f29c56f6e9d3e9d` | qualityrpa-b19f-browser-ci.yml | success |
| [53186075542](https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/53186075542) | `5bab7d6beaa9f828d7283632d3eb1412f0d91dfc` | qualityrpa-b19g-identity-browser-ci.yml | success |

The prior Linux server full regression passed 1470 tests and 2378 subtests; the disposable PostgreSQL RLS and Windows client fixture jobs passed. IND32 storage and synthetic authenticated review both passed. B19-F real-browser loopback and B19-G real authenticated MFA, RBAC, tenant isolation, separation of duties and revocation passed. These are separate candidate-head results, not a same-head certification.

For the prior Windows audit, the locked scanner and self-vulnerability audit passed, project dependency inventory contained 32 packages with no reported vulnerabilities, and tracked secrets findings were zero. One reachable-history finding remains REVIEW_REQUIRED. Scanner failure is mandatory while review is pending; no suppression, history rewrite, or exception. No historical finding details are copied here. Linux vulnerability audit remains a separate requirement.

## Candidate acceptance procedure

Five original workflows now have an explicit push trigger for this exact branch. The scanner has the same exact branch in its existing allowlist; its rules, locks, exit behavior and full-history checkout are unchanged. The 8 GitHub Actions jobs must be inspected against the same candidate SHA. Four functional workflows must complete successfully, including all required jobs, not merely a green status on another head. The Windows scanner must be inspected separately, even if the functional runs succeed. A failing scanner is not a passing security gate. Require independent review before reconsidering an actual release gate. Do not rerun or hide a finding merely to obtain a green result.

No application code, dependency, prior branch or release environment is changed. Linux server is the supported deployment model; Windows is a browser client. Real browser validation here is loopback-only, not corporate HTTPS or a real Windows browser run.

## Independent controls

The following all remain pending independent evidence (prior IND34 B16 gate; no change to certification):
- external_secret_vault
- non_exportable_signing_keys
- human_mfa_and_segregation
- trusted_time
- external_anchor_witness_audit
- cross_host_disaster_recovery
- incident_response_drill
- monitoring_and_alerting
- credential_rotation_runbook
- dependency_secret_security_review
- privileged_threat_assessment
- staging_isolation_plan

BUSINESS_DATA_SCOPE=BLOCKED  
SECURITY_GATE=BLOCKED  
STAGING_DEPLOYMENT=BLOCKED  
PRODUCTION_PROMOTION=BLOCKED
