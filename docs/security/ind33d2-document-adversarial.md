# IND33-D2 — Adversarial matrix for signed document transactions

This is a defensive test suite against a fresh, socket-only disposable
PostgreSQL cluster. It does not scan deployed infrastructure, access
actual customer information, or alter a hosted database.

| Control | Adversarial evidence |
|---|---|
| Least privilege | Individual table ACLs over five tables and five runtime/reader roles; role flags; exact execute/read function grants; forced RLS on protected state and receipt tables. |
| Binding and replay | Unsigned fixture receipts cannot be observed or replayed as signed receipts. Same intent across two families in one tenant yields exactly one commit; losing revision remains draft. Another tenant may use the same intent independently. |
| Key lifecycle | Stale rotation CAS and reuse of another tenant's or retired key denied; old-key proofs denied; fresh active-key exact replay does not mutate original receipt; retired key bytes absent in live row. |
| Atomicity | A privileged synthetic trigger deliberately fails the final signed-receipt insert after earlier changes. Old current state, new draft, and absence of both receipts are verified; a fresh proof then completes the operation. |
| Lock-time expiry | A controlled bootstrap connection holds the tenant row lock, the writer is observed waiting in PostgreSQL, and its 5-second proof expires before lock release. No state or receipt changes may result. |
| SQL validation | Invalid command, tenant, intent, MAC or expiry fields are rejected when sent directly to the constrained SQL function; read-only transaction cannot execute the mutator. |
| Protocol integrity | Offline tests reject duplicate JSON fields, nonfinite numbers, oversized messages, altered issuer bindings, malformed receipt messages and unexpected worker responses. |

The suite does not claim penetration-test coverage of production. The
temporary failure trigger and lock-holder are bootstrap test fixtures
only. The prior same-UID process-boundary limitation remains. Resource
limits, capacity benchmarks for tenant serialization, deployment secret
custody, recovery/retention policy, and final integrated certification
remain separate requirements.

No staging or production deployment is authorized. All identities, IDs,
keys, and documents are synthetic and the cluster is removed after the
test. Local tests do not prove PostgreSQL results until CI succeeds.
