# IND34-C3-B12 — one-way emergency custody stop

The new explicitly initialized schema-3 profile extends the B10 mandatory audited
profile with a separate local status store, separate checkpoint, status HMAC key,
and distinct emergency authority key. All four are cryptographically bound to
the ledger profile at genesis. Older synthetic modes remain backward compatible;
omitting the emergency store or downgrading schema 3 denies key access.

Provision a trusted EmergencyStop with private root, independent status and
authority keys, and separate FileAnchor. Pass it as emergency=stop along with
witness, admin_audit and admin_keys to both initialize_ledger and
PersistentRecoveryGate. No external service is provisioned by this pilot.

An authority produces a signed FreezeRequest for the precise ledger instance,
an enumerated incident reason, and a 120-second validity window. The authority
can deny new key resolution and administrative recovery but cannot approve a
restore. The service verifies the request and durably writes a single
authenticated freeze record before advancing the status checkpoint by CAS.
A mismatched, missing, additional, altered or partially published record blocks
recovery. The operation cannot be repeated or reversed by this API.

Normal key resolution and administrative repair acquire the same process-safe
emergency guard for the entire operation. A successful freeze waits for an
already admitted operation to leave that guard, then prevents new operations.
Read-only forensic repair assessment remains available if its ledger/witness
evidence is intact. Invalid requests leave the active status unchanged; there
is no automatic resume, key rotation, approval reactivation or release.

The local tests verify restart, pinning, schema downgrade, credential separation,
invalid or replayed freeze request, interrupted publication, rollback/tamper,
blocked repair, and concurrent in-flight release serialization. A freeze does
not erase material previously returned or terminate an already admitted
operation; actual vault-level revocation and cancellation of downstream work
require separate production controls. This is not credential rotation or an
incident resolution procedure. The clock and credentials are synthetic; same-
host storage is not an external independent trust domain, and coordinated
rollback of all stores or privileged code modification is outside this model.
No staging or production promotion is authorized.
