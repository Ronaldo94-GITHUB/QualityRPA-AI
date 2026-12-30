# IND34-C3-B13 — versioned administrative credential lifecycle

New standalone local pilot for administrative *role* credential metadata.
It does not replace the B4 recovery-material lifecycle or the B12 emergency
stop. It is not yet connected to schema-3 custody release or admin repair.

Bootstrap a private AdminCredentialRegistry with a registry HMAC key, two
distinct lifecycle-authority keys, separate checkpoint root and the exact
ledger instance. Genesis authenticates the initial role fingerprints, roots
and lifecycle authority fingerprints. No raw keys or approval tags are stored.

Read-only planning binds a rotate/revoke operation to the exact latest
checkpoint, role, action, optional new key fingerprint and creation time.
Two independent synthetic lifecycle authorities must sign the same plan within
120 seconds. The registry verifies current checkpoint and proposed key,
writes a new authenticated event exclusively, fsyncs, then advances its
checkpoint using CAS. An interrupted or inconsistent publication blocks use.

A replaced or revoked fingerprint never becomes active again. A revoked role
blocks authorization until a different fresh credential is installed under
a new dual-authorized rotation. A role-key change is serialized against
operations that acquire the registry guard. That guard verifies both current
active role fingerprints and the exact expected latest checkpoint. Stale
snapshots, historical keys, changed authority configuration, tampering,
missing records, replay, invalid/expired approvals and key collisions deny
access.

No automatic migration or resumption of a frozen custody service is provided.
The next integration must pin this registry and its trust roots in a new
custody profile, enforce a consistent lock order through release and repair,
and use a trusted clock and independent vault-backed keys. Rotation of the
lifecycle-authority keys themselves, human MFA, external WORM storage,
operational incident reconciliation and revocation of previously exported
secrets are not certified. Coordinated rollback of all local stores is
outside the threat model. No production or staging deployment is authorized.
