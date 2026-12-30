# IND32-D5 — consolidated auditable evidence gate

Baseline: commit 894f5b898a38ac73bad0deae234128a91c6d4a05, workflow
52704817262, both jobs successful. Identity regression: 106 tests and 36
subtests. Seven genuine disposable PostgreSQL laboratories reported:

| Laboratory | Distinct case labels | Scope |
|---|---:|---|
| B | 45 | tenant RLS, constraints, immutable events |
| C2 | 15 | authenticated read-only target validation |
| C3 | 24 | atomic synthetic approval, concurrency, replay |
| D1 | 29 | HMAC integrity, expiry, tenant/key mismatch |
| D2 | 22 | uncertain results and read-only reconciliation |
| D3 | 35 | key versions, rotation, revocation, downgrade |
| D4 | 31 | distinct SQL execution/read credentials |
| Total | 201 | distinct case labels, not statistically independent |
 
The version-controlled JSON matrix freezes the exact case labels and order
observed in this approved baseline. D5 runs the same seven lab modules afresh
after identity/privacy/contract regression. Storage is also rerun by the
independent storage job; **counted once** in the 201. The gate requires
successful subprocess exit, empty stderr, exactly the complete expected
ASCII output, exact counters, successful disposal marker and staging/
production blocked markers. D5 also checks checkout SHA and returns a
sanitized JSON summary of commit, matrix SHA-256 and stdout SHA-256 per phase.
Output with missing/duplicate/unknown labels, incorrect status, truncation,
unexpected content, cleanup or deployment mismatch fails closed; no raw
child errors are emitted. Unit tests deliberately simulate corrupt evidence;
they are not additional genuine database cases.

The hashes identify checked evidence, not independent attestations or
signatures. A compromised runner or trusted code could forge log markers;
the matrix is not a substitute for review of source or independent security
testing. Future additions require an explicit reviewed matrix change. No
security finding is closed merely by this summary. The separate historical
scanner finding, actual OS/process isolation, production-grade key and
credential distribution, independent audit, full regression, genuine
operational authorization and staging homologation remain release blockers.
No production promotion; no real data, external service or operational
write. Only synthetic SGQ document approval is covered by the write labs.
