# IND34-C3-B9 — checkpoint-anchored administrative incident audit

This is an optional explicit audited pilot for the B7/B8 persistent recovery
gate. It uses a separate private audit directory, distinct HMAC key and
separate checkpoint directory. The journal is initialized at ledger genesis.
All calls in a deployment must use the same approved audited configuration.

## Protocol

- Verify the complete authenticated audit journal against its independent
  atomic CAS checkpoint; reject modified, removed, additional or reordered
  records, or a mismatching audit anchor.
- Verify witness, exact repair plan, separate administrative keys and dual
  approvals as in B7. While holding the ledger writer lock, publish a durable
  audit intent before advancing the recovery anchor. No raw keys, approval tags
  or business data are stored in the audit journal.
- Publish the completion record only after verifying the recovery anchor CAS.
  Both records are linked by plan digest, ledger instance, target sequence and
  authenticated chain; only the intent/completed transition is permitted.
- Pending intent, audit corruption or audit publication failure denies new
  administrative repair and ordinary key resolution in audited mode. An
  incomplete record is an incident requiring a separate recovery procedure,
  not automatic retry. No rollback or approval reactivation occurs.
- Read-only inspection reports event count, pending status and last completed
  sequence without disclosing approval tags or key material.

## Boundaries and next gate

The same-host synthetic pilot is tamper-evident, not immutable against an
administrator who controls every store and secret. A coordinated rollback of
journal and audit anchor is outside the threat model. The optional compatibility
mode in earlier pilots does not enforce this journal; a future production
configuration must prevent bypass by policy and separate service permissions.
No real human identity, independent HSM/KMS, external WORM storage, denied-
attempt security telemetry, or operational incident review is certified.
An intent that survives a failed recovery-anchor CAS intentionally blocks all
audited recovery until independent incident reconciliation is implemented.
There is no production or staging deployment authorization.
