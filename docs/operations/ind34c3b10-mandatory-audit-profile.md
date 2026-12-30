# IND34-C3-B10 — mandatory audited custody profile

A new explicitly initialized schema-2 custody ledger binds the administrative
audit configuration at trusted bootstrap. The profile HMAC binds the ledger
path, custody checkpoint root, witness root, audit journal root, audit anchor
root, witness and audit key fingerprints, and two ordered role-key fingerprints.
The distinct, profile-specific ledger genesis is retained in the custody
checkpoint and authenticates every consumption event.

Initialize using initialize_ledger(path, ledger_key, anchor, witness=witness,
admin_audit=audit, admin_keys=admin_keys). All three additional controls are
required together. Initialization also initializes the audit checkpoint; a
partial initialization is not automatically overwritten. Reopen with
PersistentRecoveryGate(..., witness=witness, admin_audit=audit,
admin_keys=admin_keys). The key material remains in trusted process memory,
not in the SQLite profile. Each repair must use the pinned administrative role
keys. Profile substitution, omitted audit controls, key substitution, role
collisions, schema downgrade and metadata manipulation deny recovery, including
the read-only repair assessment. Fresh pairs may recover after an audited repair
only if the configured audit is complete and authenticated.

Existing schema-1 fixtures and their optional B9 audit mode remain compatible.
A schema-1 ledger is not upgraded by supplying schema-2 configuration; no
migration, automatic reinitialization or profile rotation is implemented here.
The schema-2 profile intentionally pins local absolute paths; relocation needs
a future controlled migration. Local HMAC credentials are synthetic, not
authenticated human operators or externally managed non-exportable keys. A
trusted provisioning process, protected external anchors, service-level
configuration enforcement, key rotation, a cross-host recovery rehearsal and
an independent privileged-threat assessment remain outstanding. Coordinated
rollback of all stores and compromise of trusted keys are outside this pilot.
No staging or production deployment is authorized by this change.
