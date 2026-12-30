# IND32-D6 — separate one-shot processes and purpose-specific secret channels

D6 is a disposable private-socket lab only. All 201 previous D5 evidence cases
remain unchanged and are rerun; D6 runs additional tests in a fresh cluster.

- A trusted local orchestrator verifies original human approval using the
  existing MFA/RBAC/tenant checks. It invokes fixed one-shot signer, writer
  and receipt-reader Python worker modes; no public network listener or
  arbitrary command/SQL interface is provided to users. The signer child
  receives exactly one tenant's versioned HMAC key and approval. The writer
  receives the proof and exactly one writer login secret; it does not receive
  the HMAC key. The read child receives one reader secret plus tenant/intent.
- Secrets travel over stdin, not argv or inherited environment. The worker
  subprocess has a small allowlisted environment and closed extra descriptors;
  the psql subprocess receives only the intended password. Worker protocol is
  bounded ASCII JSON with duplicate-key and extra-field rejection, canonical
  synthetic identifiers, fixed executable modes and a socket path restricted
  to the local D6 lab. Replies are validated; unexpected errors are generic.
- D4 SQL grants and D3 versioned HMAC gate remain authoritative. Tests include
  genuine MFA-to-process-to-PG approval, exact replay and receipt lookup,
  mismatched proof, reader-as-writer password, writer-as-reader password,
  additional secret field rejection, wrong socket and revoked key.
- This is **process separation, not OS security isolation**. Processes share
  the runner UID and filesystem. The orchestrator holds all fixture keys;
  a compromised orchestrator, debugger, same-UID process or privileged
  supervisor may access secrets or alter code. stdin is a distribution
  channel, not a security boundary against same-UID access. PostgreSQL still
  uses symmetric per-tenant verification keys; the signer verifies binding
  shape only and relies on trusted identity orchestration for authorization.
  psql uses PGPASSWORD with a restricted locally generated credential, not a
  production secret delivery mechanism. No sandboxed OS users, container
  hardening, mTLS, external KMS, remote service deployment, durable secret
  rotation/distribution, independent security audit or public routes.
- D2 separate-transaction reconciliation, D3 revocation and D4 database
  authorization limitations remain. Only synthetic SGQ approval; staging
  and production remain blocked.
