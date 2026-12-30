# IND33-D3 — Integrated synthetic document evidence gate

The certification freezes the ordered, explicitly reviewed PASS-marker
inventory of five document-specific PostgreSQL labs:

| Lab | Validated area |
|---|---|
| B1 | Families, revision constraints, transactional replacement and RLS (51) |
| B2B | MFA-bound signed commands, key lifecycle and atomic receipts (42) |
| C2 | Historical reconciliation, isolated lookup and uncertain responses (36) |
| D1 | One-shot signer, writer and reader credential channels (27) |
| D2 | Adversarial transaction, privilege, protocol and lock-expiry matrix (79) |

The 235-marker inventory is derived from the successfully completed
GitHub Actions run 52713171682 (commit 1d6c6834f6a658ae84e3f571bccc7b0761c7da06),
with the earlier four inventories cross-checked against run 52712493568.
Each contiguous PASS/count/cleanup/blocker stream was compared before
freezing the versioned JSON matrix. The earlier IND32 201-case gate and
23-case process lab bring the accumulated distinct lab-marker inventory
to 459; their results remain separate from this 235-case document gate. The gate executes
only these five checked-in modules, in order, in separate disposable
clusters. Each stdout must match every expected line exactly, including
the case count, cluster-cleanup marker and both deployment blockers.
A nonzero exit, unexpected stderr, malformed/missing/duplicated/reordered
output, unknown case, changed counter or missing cleanup stops the gate.

The evidence report includes the exact checked-out commit, SHA-256 of the
matrix, source-file SHA-256 values for a fixed implementation/test set,
per-lab stdout hashes and the number of document cases. The checked-out
repository must remain clean and hashes must not change while the gate
runs. The sanitized child environment excludes deployment credentials.
Raw unvalidated logs are not copied to the certification summary.
The earlier IND32 seven-lab evidence gate and IND32 process-channel lab
remain mandatory separate steps in the same workflow.

This certifies synthetic laboratory evidence only, not production
security, legal compliance, a full application release, or independently
audited penetration-test coverage. The report explicitly marks
operational certification and OS isolation as false; staging and
production are BLOCKED. The prior same-UID parent-process limitation applies.

Outstanding work includes deployment topology with separate process or
container identities and secret custody, capacity/load and recovery tests,
retention and customer-data controls for the new document tables,
integration through authenticated application routes, and production
readiness review. Neither environment promotion nor customer-data
migration is performed by this gate.
