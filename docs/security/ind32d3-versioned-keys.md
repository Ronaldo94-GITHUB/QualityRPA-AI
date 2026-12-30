# IND32-D3 — versioned signing keys, synthetic lab only

This migration requires a newly created D1 database with no provisioned D1
credentials. No conversion of an operational database. Existing independent
D1 and D2 regression labs remain unchanged.

- Each tenant has monotonically increasing integer key generations and at
  most one active key. The generation, tenant and fixed D3 domain are bound
  into the 20-second HMAC execution proof. The database requires the active
  generation; older proofs, older signer snapshots and modified version fail
  closed. D1's versionless verifier and C3 unsigned verifier are not executable
  by runtime logins in D3.
- Rotation is compare-and-swap on the latest generation, under a tenant row
  lock shared with execution. Revocation checks the exact active generation.
  Rotation has no grace interval. Historical fingerprint uniqueness prevents
  accidental key reuse even after retirement or across tenants; a uniqueness
  conflict across concurrent different tenants aborts the transaction safely.
  Existing receipts remain interpretable and can be replayed with newly
  authorized fresh proofs or observed independently through D2.
- The key-version table records state and creation/end timestamps; retired or
  revoked rows have NULL secret_key. This is logical removal, **not secure
  erasure** from PostgreSQL WAL, storage, backups or running signer memory.
  Fingerprints are private. Immutable signer snapshots must be reprovisioned
  by a trusted operator following successful rotation; stale snapshots deny.
- Admin functions are restricted to the lab bootstrap, which is a PostgreSQL
  superuser. No production admin authorization/dual control, external KMS,
  durable key distribution, scheduled rotation, granular lifecycle audit
  anchored outside PostgreSQL, or independent process isolation demonstrated.
  C3 receipts do not yet include the signing key generation. Concurrent
  rotation is serialized per tenant; writes already in flight may complete
  before revocation acquires the lock. No claim of expiry-at-commit.
- D1/D2 limitations remain: synthetic SGQ approval only, HMAC symmetric keys,
  separate identity/PG transactions, explicit receipt reconciliation. No
  operational routes, external databases, staging or production authorization.
