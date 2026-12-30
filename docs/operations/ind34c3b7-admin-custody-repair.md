# IND34-C3-B7 — witnessed administrative checkpoint reconciliation

Scope: independent QualityRPA pilot, synthetic inputs, disposable SQLite.
No production deployment, human identity integration or key vault provisioning.

## Protocol

1. The recovery gate verifies custody credentials and the current ledger/anchor.
2. The transaction inserts the consumption event, verifies the entire authenticated
   ledger and durably records a separate HMAC witness for the next checkpoint.
3. SQLite commits before anchor CAS. If publication fails, no key is returned.
   The event and both approvals remain consumed; subsequent recovery is blocked.
4. Read-only assessment accepts exactly one authenticated event ahead of the
   anchor, verifies the anchored prefix and the exact witness, and creates a
   digest-bound plan. Missing, altered, forked or multi-event states stay blocked.
5. Two distinct synthetic administrative roles authorize the exact plan with
   independent HMAC keys and a maximum 120-second window. Approvals must not
   predate the consumed event. Under a SQLite writer lock the plan is revalidated.
6. CAS advances only the anchor. No ledger is edited, no recovery is replayed,
   no prior approval is reactivated, and no key material is released.

A fresh recovery, if appropriate, requires a new ordinary pair of custody
approvals. A failed repair stays blocked. A previously witnessed one-step anchor
rollback is indistinguishable from interrupted publication using this local
evidence alone; even then the only permitted effect is forward reconciliation
after dual approval, never reversal of consumption.

## Deployment boundaries

Witness mode is an explicit pilot option; the B6 unwitnessed compatibility mode
remains unchanged and cannot be repaired by B7 without an authentic witness.
The witness, ledger and anchor are local stores, not independent trust domains.
An authenticated human workflow, external independently administered append-only
witness and anchor, non-exportable signing keys, trusted clock, key separation
across all operators and custody roles, external incident audit and a controlled
PostgreSQL recovery rehearsal remain prerequisites to operational promotion.
An orphan witness caused by transaction rollback blocks conflicting reuse of its
sequence; no automatic cleanup or override is provided. The mechanism is not a
general disaster-recovery tool.
