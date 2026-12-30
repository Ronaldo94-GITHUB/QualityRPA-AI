# IND34-C3-B15 — versioned audited custody recovery and emergency freeze

New disposable Linux laboratory mode:

    python -m scripts.ci_quality_retention_joint_recovery --versioned-admin-repair

The B15 scenario adds the schema-4 versioned custody profile to the B11 paired
encrypted PostgreSQL and identity database recovery. All earlier modes remain
unchanged. It uses distinct synthetic registry, lifecycle-authority, emergency,
witness, audit and custody keys, private temporary storage, and local socket-
only PostgreSQL instances.

Scenario assertions:

1. Bootstrap active lifecycle and emergency checkpoints bound to the ledger
   instance. Deny a missing mandatory profile.
2. A separate process exits after committed consumption before checkpoint
   publication. A reconstructed gate denies recovery pending reconciliation.
3. Obtain a read-only witnessed administrative plan; reject one/expired
   approval and substitute administrators. Revoke a role using the two
   lifecycle authorities; verify the stale and revoked gates deny repair.
4. Install a distinct replacement credential under dual authorization.
   Reject pre-rotation approvals and mixed lifecycle revisions. Require a
   new pair bound to the latest registry revision, with no denied-operation
   audit intent.
5. Publish the forward-only repair with exactly two authenticated audit
   events. It never releases keys or recreates prior approvals. Only a new
   ordinary custody pair, with the correct current profile, enables restore.
6. Restore and independently check PostgreSQL encrypted backup manifest,
   exact inventory, forced RLS, disabled writers, tenant isolation, record
   cutoff, absence of replay/reactivation and the historical key revocation
   checks from previous labs.
7. After the successful disposable restore, activate an authenticated
   emergency freeze, deny a fresh pair, rotate the administrative role
   again, and confirm that even the new credentials cannot unfreeze the
   profile. Custody count and audit event count stay unchanged.

A local fork-process test validates interruption, rotation and freeze without
PostgreSQL. The full scenario is certified only by CI after the candidate is
advanced. The emergency freeze cannot invalidate material already exported or
undo the preceding authorized restoration. Local test directories are not
independent administrative trust domains; real human MFA, external vaults,
trusted time and cross-host persistence remain outside this certification.
No staging or production promotion is authorized.
