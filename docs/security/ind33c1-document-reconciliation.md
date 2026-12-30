# IND33-C1 — Read-only reconciliation contract

A new synthetic identity-store schema and dedicated audit domain extend the
signed document candidate flow. It uses an injected trusted receipt reader,
not a database credential, network endpoint or writer. The reconciliation
method never invokes the signer or redispatches a decision.

Only the original reviewer, with a current authenticated session and
current role/module grants, can observe a previously prepared and accepted
intent. Requester account generation and permissions are rechecked. An
intervening actor or tenant revocation denies the query. Historical
observation is allowed after expiration of the review, without extending
execution authorization.

Outcomes:

- Not observed: the trusted reader returned no receipt and there is no
  prior confirmation. This is a point-in-time observation, not rollback
  evidence or permission to retry.
- Confirmed: the entire historical review binding matches the signed
  identity acceptance, and the receipt is structurally consistent with
  the expected operation. The complete receipt digest is retained in the
  authenticated audit chain.
- Unavailable: storage error, mismatched receipt, or disappearance or
  change of a previously confirmed receipt. No internal error text or
  receipt materials are returned to the caller.

Confirmation is of a historical decision, not the document's latest
state. A subsequent legitimate supersession does not invalidate a prior
receipt. The receipt digest detects differences after a trusted first
observation; it does not authenticate a privileged initial database
forgery. The stored payload digest is opaque at this stage.

Testing uses an injected fake reader and covers missing responses, later
observations, duplicates, expiration, tampering, revocation, tenant
isolation and receipt loss after reopening with the signed checkpoint.
The new coordinator carries the existing lab signer for preparation, but
the reconciliation method does not use it. Dedicated database reader,
SQL permission boundary, transport and disconnect-after-commit integration
tests are IND33-C2. No real PostgreSQL reconciliation is claimed here.
No staging or production deployment.
