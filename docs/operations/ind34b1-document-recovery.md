# IND34-B1 — Cold backup and quarantined restore drill

The lab uses only generated synthetic records, identities, signing keys
and passwords in a temporary private directory. It shuts down its own
PostgreSQL instance before copying PGDATA, snapshots SQLite with the
backup API and independently retains the signed identity checkpoint.
A bounded SHA-256 file/directory inventory rejects links, special files,
missing/extra files and changed bytes. A corruption fixture demonstrates
rejection before restore. The backup contains synthetic credentials and
key material, so it is never exported or uploaded; temporary permissions
are private and both clusters and the backup are removed by the drill.

After the frozen cutoff, one real signed transaction commits and is
confirmed in the original lab. The original stops and the backup is
restored to a fresh private Unix socket and data directory with the
same PostgreSQL major version and synthetic login verifiers.

Before any restored application-facing reads, the lab verifies that a
pre-cutoff revocation survived, revokes the remaining active document
key, and disables both document writer logins. The recovered writer
must be denied. The reader retains the narrowly scoped C2 permissions.
Forced RLS and tenant-separated receipts are checked.

The newer independently retained identity checkpoint must reject the
older SQLite snapshot. For this drill only, recovery explicitly resumes
from the separately saved cutoff checkpoint, not by silently replacing
the latest anchor. The prior receipt is confirmed and the post-cutoff
receipt is absent. Absence is not automatic rollback or retry authority.
The post-cutoff transaction is deliberately outside this backup and is
reported as lost relative to the restored point. No automatic promotion,
replay, re-enablement of keys or restoration of customer sessions is
authorized.

The measured restore-and-validation interval is a descriptive local
recovery drill timing, not a production RTO. The explicit lost-operation
count demonstrates a nonzero recovery point, not a time-based production
RPO guarantee. This is cold physical copy with an independently retained
in-memory checksum inventory, not encrypted backup storage, PITR/WAL
archiving, tamper-resistant external attestation, remote disaster recovery,
or proof of backup durability under power loss. Restore to a different
PostgreSQL major version is unsupported by this exercise. A production
plan must independently reconcile all post-cutoff security revocations
and transactions, rotate credentials, invalidate sessions, use protected
encrypted storage and obtain human approval before unquarantining.

CI runs the entire synthetic database drill after the certified IND33
matrix and IND34-A capacity baseline. The local tests cover manifest,
corruption and SQLite snapshot mechanics; no PostgreSQL recovery is
claimed until CI passes. No staging/production deployment.
