# IND34-C3-B11 — mandatory audited profile in paired PostgreSQL recovery

New Linux disposable mode:

    python -m scripts.ci_quality_retention_joint_recovery --audited-admin-repair

Existing plain, encrypted, custodian, persistent and administrative repair modes
remain unchanged. B11 uses the B10 schema-2 custody ledger, mandatory local
audited profile and independent journal checkpoint in the B8 encrypted paired
PostgreSQL/SQLite scenario.

Checks include:
- Separate synthetic audit key, pinned administrative role keys, independent
  witness and checkpoint directories, and authenticated genesis.
- A missing audit profile denies otherwise valid recovery before consumption.
- A Linux child exits at the boundary after committed custody consumption but
  before checkpoint publication. No restored directory may exist.
- A reconstructed configured gate requires an exact witnessed repair plan.
  Omitted configuration and alternative administrative keys deny assessment
  or repair. One or expired approval denies repair, with no audit intent.
- The valid dual-administrator repair produces exactly two externally
  checkpointed audit records (intent and completion), no key release and no
  ordinary approval reactivation.
- A fresh pair without the mandatory audit profile is denied and remains
  available for the correctly configured gate. The correctly configured gate
  consumes the new pair, advances the custody checkpoint and preserves the
  audit journal.
- Recover the real encrypted PostgreSQL and SQLite laboratory backup and verify
  the existing cutoff, isolation, credential, RLS, revocation and cleanup checks.

The local process test verifies the interruption and audited recovery path
without requiring PostgreSQL. PostgreSQL integration is certified only by an
actual successful disposable CI run. The audit journal and checkpoint are
separate directories on the same host, not independent administered hardware
or WORM storage. Credentials are synthetic. No production or staging permission,
real human authentication or external secret-vault certification is implied.
