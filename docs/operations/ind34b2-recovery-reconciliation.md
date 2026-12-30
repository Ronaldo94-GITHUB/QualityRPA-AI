# IND34-B2 — Read-only post-cutoff recovery plan

The synthetic drill extends B1 with an independent, in-memory HMAC-SHA256
inventory of known intents and receipt digests at the cutoff and latest
observed source checkpoint, plus document key version/state history.
It retains the expected authentication tag separately from the inventory.
No key bytes, database passwords or receipt payloads are included in the
inventory. The trusted operator observes the four explicitly known
tenant/intent pairs; this is not proof of completeness for a real system.

The comparator requires both authenticated evidence and the independently
retained tag. It rejects incomplete or duplicated observations, historical
source-receipt disappearance, invalid checkpoint progression, terminal key
regression, enabled writer logins or active recovered keys. It distinguishes
preserved receipts, confirmed post-cutoff operations absent in the backup,
missing pre-cutoff receipts, unexpected/changed receipts and unobserved
intents. None authorizes replay, rollback, reactivation or promotion.

The real lab repeats the B1 restore and explicitly rotates and revokes a
synthetic key after the cutoff; the recovered key history lacks that
version, which must be flagged even after quarantine. The comparison
does not mutate the recovered database. It reports aggregate evidence
only and requires manual review. Both clusters remain disposable.

This is a trusted test coordinator with in-memory independent evidence,
not a durable append-only journal, witness service, authenticated proof
of checkpoint ancestry, or production recovery approval mechanism.
A real operational recovery would require externally retained signed
high-water marks, a complete transaction/revocation inventory, encrypted
backup custody, session invalidation, fresh credentials, human signoff,
and separate controlled remediation. No staging or production changes.
