# IND34-C3-B14 — versioned administrative credentials in custody recovery

New explicit schema-4 ledger profile integrates the mandatory B10 audit, B12
emergency stop and B13 versioned role-credential registry. Existing schema-1,
2 and 3 profiles remain unchanged. No in-place upgrade is authorized.

Trusted bootstrap passes credential_registry and credential_created along with
witness, admin_audit, admin_keys and emergency to initialize_ledger. The
registry's genesis is initialized for the exact ledger instance. The custody
profile authenticates registry roots, signer and lifecycle-authority key
fingerprints, as well as the mandatory audit and emergency stores. It binds
the role identities rather than static role-key fingerprints. Operational
reopen requires the current registry checkpoint and current role keys.

Every ordinary custody release and administrative repair holds locks in the
order emergency stop -> credential registry -> ledger writer -> checkpoint
publication. A credential change takes only the registry lock. Thus an
already admitted operation can finish before rotation commits, while new
operations cannot use a revoked key or an old checkpoint. A compromised
administrative role revocation blocks both ordinary custody release and
repair until a distinct, dual-authorized replacement is installed. Credential
rotation cannot unfreeze an emergency stop.

Administrative repair approvals in schema 4 include the exact lifecycle
checkpoint in their HMAC payload. Both approvals must match the current
revision: an approval from an unchanged role but an earlier revision also
fails. A legacy approval without this field cannot authorize schema-4 repair.
The original one-use custody approvals, read-only repair assessment and
forward-only audit protocol are preserved.

Role key reuse against other profile controls is denied on reopen. The
standalone registry can record a candidate that collides with another
component's key not known to it; this makes the integrated gate unavailable
until an independently approved distinct replacement is installed.
The tests use synthetic HMAC credentials and same-host directories; they
certify neither external vault revocation of already exported material nor
real human identity, trusted clocks, cross-host locking or immutable storage.
No automatic unfreeze, operational migration, staging or production release
is authorized. PostgreSQL end-to-end rehearsal with schema 4 remains a
separate upcoming gate.
