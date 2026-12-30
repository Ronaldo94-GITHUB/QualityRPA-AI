# IND32-C3 — synthetic document approval transaction

Scope: isolated private PostgreSQL socket lab, generated identities and document IDs only.
No route, real data, external service, staging or production. This is a first write
candidate, **only** for SGQ document approval from draft version 1 to current version 2.
Other eight review operations remain unsupported.

- C3 identity schema 13 has its own signing domain. It reuses C2's authenticated
  reviewer, live MFA session, explicit module grants, active requester generation,
  signed acceptance, separation and revocation checks. The only caller inputs
  are session and synthetic intent; command and binding derive from signed state.
- A trusted provisioner binds each synthetic document to its author. The PostgreSQL
  function additionally requires the matching author, different reviewer, fixed
  tenant login, matching context, active tenant and version 1.
- An immutable approval row is both receipt and source of effective version/state.
  A security-invoker view derives the state; the earlier C2 base records are
  deliberately unchanged. Primary and unique keys prevent repeated transitions.
  Exact replay returns replay; altered binding or second intent is denied.
- RLS and composite FK protect tenant association; app login cannot insert, update
  or delete receipts directly. Registry row lock serializes with suspension.
- CI tests actual rollback, concurrent replay, cross-tenant denial, wrong author,
  unsupported/rejected decisions, state projection, no direct mutation and audit.
- PG receipt carries signed identity instance and acceptance tag as linkage, NOT
  an independent cryptographic verification by the database. Only private lab
  logins get function execution. A compromised holder of such credentials can
  fabricate a binding; separate least-privilege execution identities and an
  independently verifiable approval credential are required before deployment.
- SQLite and PostgreSQL are separate transactions: the signed acceptance precedes
  dispatch, and PG receipt is authoritative if its commit succeeds but SQLite
  result audit fails or client loses its response. Retry the exact still-valid
  intent; never assume unavailable means rolled back. No distributed transaction,
  durable reconciliation worker, externally anchored checkpoint or guarantee
  against expiration mid-dispatch. The trusted lab bridge is bounded by a SQL
  statement timeout. The concurrency SQL fixture bypasses human authentication
  intentionally for database invariant testing only.
- No integration with legacy NC/SGQ routes or C2's initial-state reader; no
  business side effects. Real operation-specific state and evidence contracts,
  identity/DB credential hardening, failure recovery, independent security review
  and full CI regression are release blockers. Production remains blocked.
