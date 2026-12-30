# IND34-C3-B8 — paired recovery after interrupted custody publication

This pilot adds the `--admin-repair` mode to the existing disposable Linux
PostgreSQL/SQLite recovery lab. It preserves every existing mode. Run with:

    python -m scripts.ci_quality_retention_joint_recovery --admin-repair

The synthetic, non-root runner uses two private Unix-socket PostgreSQL clusters
and private temporary directories. Source and restored clusters are stopped
in finally blocks and the temporary root is removed on exit.

## Certification scenario

- Create two synthetic tenants with distinct retention inventory; capture a
  quiescent paired encrypted SQLite and PostgreSQL backup.
- Rotate the historical recovery key and require two process-issued custody
  authorizations bound to the exact encrypted package.
- A separate Linux child commits consumption and writes a witness, then exits
  with code 73 at the precise anchor-publication boundary. The parent requires
  that exit code, no restored directory, and an unchanged anchor.
- A fresh gate rejects recovery while the anchor diverges. Read-only assessment
  must prove a one-step authenticated chain and witness without altering ledger
  bytes. One or expired administrative approval is rejected.
- Two independently keyed, synthetic administrative authorizations permit
  forward-only CAS; the ledger stays byte-identical, no key is returned, no
  restore directory is created, and repeated repair is rejected.
- The interrupted custody approvals remain consumed. Only a new pair can
  resolve historical keys. The external checkpoint advances to event 2.
- Verify encrypted PostgreSQL manifest, exact cutoff inventory, isolated
  tenant B, disabled writers, forced RLS, no active signing keys, missing
  post-cutoff decisions/requests, no replay/reactivation or disposal authority.
- Retain revocation and pre-revocation registry replay denial checks.

The CI records per-case PASS and cleanup markers without dumping keys or
approval tags. A child process exits at a deliberately injected boundary;
this is not a power-loss or host-loss durability certification. Administrative
roles and storage are synthetic and colocated; no real human identity, external
witness vault, externally durable incident audit or cross-host trust boundary
is certified. No staging or production deployment is permitted by this lab.
