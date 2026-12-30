# IND33-B2A — Authenticated document proof candidate, offline only

IND33-B1 validates transaction families in a disposable PostgreSQL cluster.
This slice does not expose or change that fixture mutator. It establishes
the Python-side contract for a candidate proof following human review.

The new isolated identity-store schema reuses the signed identity audit
chain, role/module scopes, fresh single-use TOTP at acceptance, request
generation, requester/reviewer separation, review TTL and revocation checks.
Only the original currently authorized reviewer can prepare a candidate.
The store derives all review fields from the authenticated audit chain;
a caller supplies only the session and intent identifier.

The domain-separated HMAC-SHA256 binds tenant, immutable synthetic record ID,
operation, expected state version, intent ID, identity instance, authenticated
acceptance tag, requester, reviewer, human acceptance, key version, issued
time and expiry. Expiry is at most 20 seconds and never exceeds the review
deadline. This is service authentication, not a public-key human signature.
The audit records candidate preparation, not an operational commit.

The dedicated signer uses an in-memory per-tenant key snapshot. Offline
verification checks that snapshot and the time interval. Rotation is tested
by replacing the snapshot; an old signer snapshot still holds its old key.
No durable key lifecycle, immediate revocation of previously signed
candidates, network dispatch or SQL verifier exists in this slice.
No application route returns the candidate to a user. The record ID and
requester bind the intended target; this slice does not establish that the
record exists, that the requester owns it, or that its family/state matches.
Those facts must be resolved from authoritative locked storage before execution.

Next IND33-B2B: establish SQL-side canonicalization parity, active key and
tenant checks, authorized immutable family/revision resolution, expected state,
locked atomic transition, database-generated decision date, durable receipts,
and a least-privilege writer. Do not treat this candidate as a capability for
existing approval endpoints. Reconcile uncertain outcomes separately.

Staging and production remain blocked; synthetic data only.
