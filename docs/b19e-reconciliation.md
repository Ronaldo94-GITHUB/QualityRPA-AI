# B19-E — isolated reconciliation candidate

Candidate only; no merge into original branches, no deploy, no real data.

## Provenance
- Audit base: cd4caadf7997ad1af9d4af25f049df6f97ed60cf (run 52975156401).
- Linux server profile: 488cccaaee9df5c3229543f29ddfe69d4675d016 (runs 52974161305 and 52974161132).
- Common parent: bfdcf75afdd88b079fb26ee4b58ba60f7d36c9a3.
- Reviewed prior run 52974161305: Linux 1460 passed, 2373 subtests; disposable PostgreSQL RLS and Windows frontend fixtures passed. Not a real Windows browser or Windows native server certification.
- Reviewed prior run 52975156401: scanner integrity and self-audit passed; 32 dependencies, 0 findings; 454 tracked files, 0 detected secrets; 1 reachable-history finding categorised as fixture-shaped literal outside test function in test path. This is not proof of synthetic provenance, nor a scanner exception. Scanner gate BLOCKED.

## Candidate scope
- Preserve all application sources, tests, scanner code and dependency locks from the audit base.
- Bring in the three Linux-profile files, enable the existing Linux full regression, IND32 synthetic labs, and Windows scanner audit only on this extra lab branch.
- Keep the native Windows server unsupported. The Windows scanner audits the Windows project lock; Linux dependency vulnerability audit is separately required before deployment.
- Old CI results are evidence for their exact heads only. New candidate must run the three workflows; scanner may fail closed while the historical finding is pending.
- Required independent review: confirm original fixture provenance and absence of production use without publishing credential material; if uncertain treat as exposed, revoke or rotate through owner and document scope. Do not rewrite history, suppress scanner findings or mark as passing.
- Real HTTPS browser E2E, independent external controls and production approval remain pending.

STAGING_DEPLOYMENT=BLOCKED
PRODUCTION_PROMOTION=BLOCKED


## R1: exact scanner branch precheck
- Run 53159656723 at de042df4760f8332d040e28e4314dcf8fe8276d8: Windows scanner tooling policy and targeted SQLite regression passed (12 tests and 3 subtests). The actual audit exited 3 before scanning (PRECHECK_OR_IO_FAILED).
- Code inspection identified the exact B19-E branch missing from EXPECTED_BRANCHES. Add only the exact B19-E ref; retain clean checkout and complete Git history requirements. Do not approve the preparation branch, glob patterns, dirty checkouts, or detached HEADs.
- Existing historical finding is unresolved. Neither the new branch allowlist nor an offline regression can classify it as benign or clear the scanner gate.
- Re-run the scanner and all required workflows on the promoted B19-E R1 head. No deployment authorization.
