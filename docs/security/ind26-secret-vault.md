# IND26 — encrypted synthetic secret vault

Independent V3 candidate, offline only. No INNA, provider, real ERP, financial
posting or production activation. No HTTP routes added and no schema migration
or changes to existing data. Schema 5 is explicitly initialised in a **new**
disposable SQLite file; the existing schema 4 pilot remains unchanged. Existing
HTTP modes deliberately cannot adopt schema 5. Only the fixed ERP, automation
and intelligence purposes and DEMO tenant identifiers are permitted.

## Controls

- AES-256-GCM (PyCA cryptography), with HKDF-SHA256 key derivation separated by
  vault instance, tenant and purpose. Authenticated associated data binds those
  identifiers, credential generation and master key identifier. Any ciphertext
  or context tampering fails closed.
- Only randomly generated 32-byte synthetic credentials are accepted by the
  offline provisioning method. No import of free-form credentials or real
  secrets. The internal demonstration proof uses HMAC-SHA256 over a bounded
  challenge after current MFA-backed session, active tenant, explicit module
  grant and administrator role verification. It is not a service authentication
  protocol, and does not return plaintext or confer any external permission.
- Random 96-bit AES-GCM nonces persist in a unique per-key ledger, including
  past committed generations. A collision, missing key, audit failure or
  capacity failure aborts the transaction. Maximum 10,000 committed encryptions
  and 64 active-key generations; no silent pruning or reactivation.
- Credential replacement and encryption-key rotation are distinct. Rotation
  re-encrypts all existing records, even inactive tenants, under a new key
  without changing their underlying synthetic credentials. Every change and
  audit is in the same SQLite transaction. Concurrent rotations serialize.
- Independent key ring, no reuse of the MFA master; no key material in SQL,
  audit, Git, environment variables, CLI arguments or public output. POSIX
  custody uses a resolved private directory outside the checkout (0700,
  owner UID), exclusive creation, file mode 0600, regular-file and single-link
  checks, no direct symlinks, exact key length and key identifier validation.
  Use an operator-owned private parent hierarchy on a trusted local filesystem.
  Windows file custody intentionally fails closed (ACL/DPAPI design pending);
  in-memory synthetic tests still run on Windows.
- No new routes, network operations or operational permissions. Scanner
  findings are not suppressed; CI runs the targeted and integrated tests with
  explicitly constrained dependencies.

## Validation

Run from the repository with the project virtual environment:
`python -m pytest tests/test_secret_vault.py -q`
The tests create disposable synthetic databases and keys; no actual secrets
need to be placed on disk. They check reload, confidentiality, authenticated
context binding, role/grant/tenant denial, suspension, session revocation,
rotation, replaced secrets, audit rollback, nonce collision, concurrency,
schema separation, and key-file custody/platform denial. Existing database
schemas and HTTP boundary modes are preserved.

## Outstanding release gates

This is not whole-database encryption, a KMS/HSM, escrow or an enterprise
credential manager. The trusted local operator/process can access key material.
Python cannot guarantee memory zeroisation; operating system page cache, swap,
crash dumps and backups need separate protection. The nonce ledger prevents
reuse within the current consistent vault, not malicious rollback or restoration
of an older snapshot with the same key. Restoration must use a new key before
writing and undergo a separate recovery drill. Key rotation does not erase
historical ciphertext from SQLite pages or backups; retain old keys under
explicit recovery policy until validated backup retirement. Do not remove old
keys automatically. The existing audit is bounded/transactional, not signed or
externally immutable. No deployment, Windows ACL verification, real secret
custody, automated provider authentication, encrypted operational data or TLS
is certified by this stage. Production remains blocked.

References: https://cryptography.io/en/latest/hazmat/primitives/aead/
and https://cheatsheetseries.owasp.org/cheatsheets/Secrets_Management_Cheat_Sheet.html
