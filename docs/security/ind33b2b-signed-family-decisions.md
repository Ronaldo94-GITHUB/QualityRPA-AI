# IND33-B2B — Signed document family transactions in a disposable lab

The SQL migration accepts the B2A candidate domain only through a dedicated
security-definer entry point, with closed argument grammar and byte-for-byte
canonical JSON parity checked against Python. The HMAC is validated using
the tenant's active document-specific key; the database checks proof time
after obtaining locks. The historical approval domain is unaffected.

The runtime role is bound to a tenant by its authenticated database login
and matching transaction context. The target family and revision are resolved
from the tenant's uniquely constrained record ID, not from caller-supplied
family metadata. Author and expected state version must match the authoritative
revision. A database-generated UTC date is used for the transaction.

An exclusive tenant registry lock serializes decisions, key rotation and
tenant suspension. A family row is also locked. This favors correctness
over concurrent throughput within a tenant; a capacity benchmark is pending.
Activation supersedes the current revision atomically, rejection preserves
the current revision, and obsolescence ends it. Both the ordinary lifecycle
receipt and the signed binding receipt commit with the state changes.
Exact review replay requires a valid currently active candidate and matching
record, operation, version, author, reviewer, identity instance and acceptance
tag. A legacy fixture receipt cannot be recognized as a signed replay.

Key administration remains bootstrap-only. Active document keys are distinct
from previous approval keys at provisioning; retired/revoked secret bytes
are cleared from the live key table. This is not secure erasure of backups or
WAL. No direct table grants are given to reader or writer roles. The existing
writer logins may call the new scoped function only in the disposable lab.

The CI lab exercises a genuine MFA acceptance through Python to PostgreSQL,
plus explicit synthetic fixture proofs for decision matrices, tampering,
rollback, concurrency, rotation, revocation, tenant suspension and direct
access denial. Human acceptance is trusted through the signer; immediate
identity-side revocation of an already issued proof is not guaranteed before
its short expiry. Persistent production credential custody, signer process
isolation for the new domain, audit reconciliation and human-readable receipt
access remain pending. No network-facing route or deployment is introduced.

Production and staging are blocked. All data are synthetic.
