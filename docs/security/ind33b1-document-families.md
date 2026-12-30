# IND33-B1 — Synthetic document revision families

This lab extends IND33-A's offline lifecycle with a separate disposable
PostgreSQL schema. It does not replace the existing document tables, alter
existing approvals, or promote a deployment.

- Per tenant and family: one draft, one current revision, sequential revision
  numbers, unchanged type and sector, nondecreasing dates.
- Each revision has its own optimistic state version (1, 2, 3), distinct from
  the document revision number.
- Approval atomically marks the previous current revision as superseded,
  activates the new revision and records the decision and replaced record.
  Rejection preserves the current revision; obsolescence ends it.
- A tenant registry lock coordinates suspension; a family row lock serializes
  competing decisions. Same-intent exact replay returns the original decision
  status, not a fresh transition. A collision across families rolls the
  transaction back if the unique receipt constraint wins concurrently.
- The dedicated reader uses the existing tenant-bound database identity and
  returns only revision number, synthetic record ID, state and version.
  It can read same-tenant families by known family ID; human authorization
  is not implemented for this new read path.
- Fixture writes require the privileged bootstrap login and synthetic IDs.
  No new runtime write permission, authenticated human proof or production
  credential is introduced. The author/reviewer check here is only a fixture
  invariant, not proof of identity or MFA.
- CI tests rollback, replacement, replay, rejection, obsolescence, concurrent
  decisions, permission denial, cross-tenant isolation and suspension, using
  a new private socket-only cluster that is always removed.

Next: IND33-B2 signed command binding, authenticated review and least-privilege
writer; separate follow-up for receipt reconciliation, retention and migration.
Real-data import, staging deployment and production promotion remain blocked.
