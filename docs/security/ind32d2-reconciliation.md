# IND32-D2 — synthetic receipt reconciliation

Only SGQ document approval from version 1 to 2. No new database migration,
production, staging or external service. D2 uses the D1 signed write gate in
a fresh cluster and an isolated identity schema 14/signing domain.

The original reviewer with an active authenticated session, review role and
explicit grant may inspect an exact historical receipt, even when the execution
intent's ten-minute TTL has expired. Intervening identity or tenant revocation
events deny access. The result never authorizes or triggers a write. The SQL
reader requires the authenticated tenant login, RLS, and a repeatable-read,
read-only snapshot; missing authorization is unavailable rather than absence.
The receipt must match tenant, record, intent, instance, signed acceptance tag,
author, reviewer, version 1 and destination version/state 2/vigente.

- confirmed: exact immutable receipt visible.
- not_observed: no receipt visible in that snapshot; **not** proof of rollback,
  in-flight operation absence or permission to retry.
- unavailable: unreadable/mismatched response or disappearance of a receipt
  previously confirmed in signed local history.
- denied: identity, grant, review or scope invalid.

The local audit chain records observations and forbids transitioning from a
known confirmed receipt to not_observed. The injected fault after successful PG
commit but before SQLite result audit is recovered by reopening with the last
trusted checkpoint and observing PG; no attempt to undo the committed result.
Tests also inject loss before dispatch and loss of a response after commit,
not actual network outages, and simulate privileged receipt deletion in a
disposable cluster. No real side effects. No background worker or outbox;
reconciliation is explicitly requested by the original reviewer. No durable
independently anchored checkpoint, distributed atomicity, full database
compromise resistance or guaranteed recovery across irrevocable identity
revocation. Existing D1 trust and key-management limitations remain.
