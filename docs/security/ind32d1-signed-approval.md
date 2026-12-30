# IND32-D1 — independent database proof gate (synthetic SGQ)

The earlier C3 lab remains intact. D1 uses a new disposable PostgreSQL cluster,
applies IND25/B/C3 and adds D1. No external database or deployment.

- The trusted application identity store revalidates the accepted review and
  constructs the same exact C3 Approval. The signer adds HMAC-SHA256 using a
  separately generated 256-bit per-tenant key and a 20-second validity interval.
  The delimiter-separated ASCII payload has a closed grammar and a fixed domain
  and includes tenant, record, intent, identity instance, acceptance tag, author,
  reviewer, version and expiry. The private transport receives a proof, not a
  signing key. The SQL function reconstructs the payload using authenticated
  tenant context, checks database clock, key state and the MAC before invoking C3.
- Unsigned function execution is revoked from both bridge logins and the
  shared runtime role. Key rows are owner/provisioner only; no runtime key
  read or write. Missing, disabled or cross-tenant key denies. C3 immutable
  receipt and exact replay semantics remain unchanged.
- Test cases cover real MFA-to-signed-write, exact replay, changed bindings,
  bad/wrong-key MAC, expired/future proofs, disabled key, role and tenant
  bypasses, unauthorized original function, and preserved tenant state.
- HMAC is symmetric: the verifier and trusted signer share the key; the
  database independently verifies the *execution proof*, not the original
  human signature or MFA itself. This is not non-repudiation or a substitute
  for trusted identity authorization. The lab instantiates signer, transport,
  and privileged provisioner in one process; isolation from a compromised
  application process or DB supervisor is NOT demonstrated. Runtime SQL
  permissions are tested using restricted login only. No durable key rotation,
  external secrets manager or independently anchored audit implemented.
- Database clock and application wall clock are separate from synthetic MFA clock.
  The proof is checked after tenant/key locks, before the transition; a transaction
  can still complete after the proof's deadline. The lab uses bounded statement
  timeouts; there is no distributed atomic commit or guaranteed expiry-at-commit.
  C3 retry/reconciliation limitations remain. A valid proof can be replayed
  only within its window; exact receipt replay has no additional effect.
- All other reviews and operational routes remain blocked. Production and
  staging are not authorized. Additional independent security review,
  fault recovery, credential/process isolation and rotation remain mandatory.
