# IND33-D1 — Purpose-separated document worker processes

This disposable lab creates one-shot child processes for the new document
proof domain. Requests have closed, bounded JSON schemas, duplicate keys
are rejected, child failures are redacted, and no secrets are passed on
the command line or inherited environment. Children close inherited file
descriptors. The child SQL client accepts only the private Unix-socket
layout of this lab and only its fixed purpose/tenant database role.

- Signer receives one tenant key and an authenticated review binding, but
  no database password. Candidate lifetime is bounded by the review
  deadline and 20-second proof window.
- Executor receives only the signed candidate and one writer password.
  It can submit through the scoped SQL entry point, not administer keys
  or query historical receipts.
- Reader receives only one reader password and exact intent lookup.
  It uses the C2 read-only transaction and cannot submit decisions.

The trusted identity coordinator now accepts a configured issuer interface
instead of requiring the local signer class. It validates the returned
candidate's exact review, type and time bounds and checks time and session
again after the issuer returns. A malformed, failed or expired response
produces an unavailable event, not a candidate. This does not expose an
issuer selection or signing endpoint to callers. PostgreSQL independently
verifies the signature.

The CI lab prepares real synthetic MFA decisions for two tenants, exercises
approval, rejection and obsolescence through a signing subprocess and an
execution subprocess, then verifies historical receipts in a separate
reader subprocess. Negative tests cover tampering, swapped credentials,
extra secret fields, unauthorized read/execute, external socket paths,
revoked keys and isolation.

**Boundary:** this is logical, one-shot credential-channel separation,
not an OS sandbox, container boundary or production service isolation.
The trusted fixture parent still holds all synthetic keys and passwords;
workers operate under the same OS user and can import shared code. A
compromised parent or same-UID process is outside this lab's guarantees.
A deployment would need separate identities, secret custody, OS/network
policy, resource limits, and revocation/incident procedures. No deployment
or real data is authorized. Staging and production remain blocked.
