# QualityRPA AI V3.0 — security programme (IND22-A)

Scope: independent development branch, synthetic local demonstration only.
No production, real customer data, public hostname, INNA runtime, ERP transaction,
billing, cloud resources or autonomous industrial action are authorised.

## Threat model and first gate

The existing panels authenticate with a local shared integration key and use
globally scoped, distinct module ledgers. Passing a synthetic identity token
into those routes would **not** create tenant isolation. The new explicit
`QUALITYRPA_IDENTITY_MODE=pilot` permits only /health, /seguranca and the six
reviewed identity API paths. It rejects all business APIs, the legacy key,
remote peers, forwarded headers, duplicate authentication headers, foreign
origins, query parameters, and oversized bodies. Unknown mode fails closed.
The legacy demonstration is still the default, and the new pilot endpoints
are disabled in that mode. Never expose either on a public network.

The operator provisions synthetic identities offline; no public registration.
An independently handed-off 128-bit single-use login code is required in
addition to a passphrase. Only password KDF output, salt and digests of codes
and bearer sessions are persisted. Codes are **not** TOTP, WebAuthn, passkeys
or a certified phishing-resistant MFA implementation. Their independent
custody must be arranged; entering two strings alone does not prove two
independent factors. Real MFA enrolment/verification and account recovery
remain separate production gates.

The password KDF is scrypt (N=32768, r=8, p=3, 32 MiB nominal), selected to
avoid installing new application dependencies; Argon2id remains a migration
option. Two concurrent KDFs per process; durable global and account login
quotas; generic denial; quota windows begin with the first attempt. Password
screening is a preliminary local policy, not a complete compromised-password
service. Bearer sessions are random 256-bit values, stored by digest, eight
hour maximum and fifteen-minute idle expiration. Logout and offline rotation
or disable revoke sessions transactionally; up to five active sessions per
identity. Bearers and login codes are never placed in URLs or browser storage.
Close the browser to lose the in-memory credential; server session remains
until expiry or explicit revocation.

Directory and audit queries derive tenant and role from the session, not
request parameters. Administrator can read their own tenant's synthetic
accounts and latest 100 retained events; other profiles only access their
own identity and sessions. This is real isolation in the **identity ledger
only**. The audit ledger is transactional and retention-limited, not an
independently tamper-resistant compliance log. At the capacity limit new
audited operations fail closed; the operator must address availability.
The database schema identity must match; no implicit database creation,
schema adoption or collision with configured module paths. SQLite file and
parent directory must be protected by operator permissions; Windows ACLs
must be managed outside this pilot. No encrypted-at-rest database claim.
No production TLS, WAF, RLS, billing or external service is mounted.

## Local use (for a future synthetic operator)

With the existing project virtual environment and an existing private directory
outside the Git checkout, set `QUALITYRPA_IDENTITY_MODE=pilot` and a new,
separate `QUALITYRPA_IDENTITY_PATH`. Never point this at any module or existing
file. Execute `python scripts/identity_operator.py init`, then
`python scripts/identity_operator.py provision DEMO-ORG DEMO-ADMIN administrador`
in a private interactive terminal. Enter a unique passphrase; transfer the
generated single-use codes separately. Never paste credentials into chat, Git,
logs or screenshots. The CLI also supports `reset` and `disable` for the
same synthetic tenant/user identifiers. Reset rotates codes and invalidates
all sessions; disable invalidates the account. Start Uvicorn on 127.0.0.1 with
`--no-proxy-headers --no-access-log` and navigate to /seguranca. Terminate that
process before returning to legacy_demo. The two modes are deliberately not
operable simultaneously. No customer registration is offered.

## Consolidated control matrix (target, not a certification)

Each item must have test evidence and an independent review where appropriate.
P = preliminary/candidate scope, E = existing local evidence, F = future gate.
The automated baseline before this change was 610 tests and 452 subtests,
CI on Windows/Linux and dependency/secret scanners without findings.

| ID | Control | Status/scope after IND22-A implementation |
|---|---|---|
| 01 | Individual authentication | P: synthetic identity pilot |
| 02 | MFA | P: separate one-use code; real enrolment, TOTP/WebAuthn pending |
| 03 | Passkeys/WebAuthn | F |
| 04 | Password KDF | P: scrypt; no new dependency, Argon2id migration optional |
| 05 | Password recovery | P: offline authorised rotation only; online recovery pending |
| 06 | Brute-force restriction | P: persistent account/global login quotas |
| 07 | RBAC | P: server-side identity permissions; business roles pending |
| 08 | ABAC | F |
| 09 | Least privilege | P: default-deny pilot, no operational rights |
| 10 | Session expiry/revocation | P: opaque digest-stored sessions |
| 11 | TLS | F: real staging certificate and transport verification |
| 12 | WAF | F |
| 13 | DDoS | F |
| 14 | Rate limits | E/P: local AI plus identity login; API-wide multi-instance pending |
| 15 | SQL injection | E/P: parameterised identity queries; systematic SAST/DAST pending |
| 16 | XSS | E/P: CSP, text-only identity UI, frontend testing pending |
| 17 | CSRF/SSRF | P: no cookies, same-origin checks and no pilot egress; broader review pending |
| 18 | Per-resource authorisation | P: identity + 28 explicitly granted modules, synthetic records only; real business routes blocked |
| 19 | Replay/idempotency | E/P: existing simulations and consumed login codes |
| 20 | Key/credential rotation | P: offline password/code rotation, synthetic credential and encryption-key rotation in IND26; external custody pending |
| 21 | Multi-tenant isolation | P: explicit tenant registry and lifecycle revocation; separate PostgreSQL RLS candidate in disposable CI; legacy APIs blocked |
| 22 | Secret management and PostgreSQL RLS | P: disposable PostgreSQL RLS; separate IND26 AES-GCM synthetic vault, POSIX key custody; managed secrets and operational migration pending |
| 23 | AI provider controls / data encryption | E/P: external provider disabled; AES-GCM encryption in synthetic vault only; operational data encryption and provider policies pending |
| 24 | Human approval (financial/industrial) | E: simulated workflows only, no real execution |
| 25 | Audit and traceability | E/P: separate local logs, identity transactional audit; immutable remote audit pending |
| 26 | Personal data export | F: real data forbidden in pilot |
| 27 | History erasure | E/P: session delete; privacy lifecycle across modules pending |
| 28 | Dependency vulnerability scans | E: repeat at every CI run |
| 29 | CI/CD security validation | E/P: Windows/Linux regression, scanners, identity runtime |
| 30 | Dev/staging/production separation | P: explicit local pilot and production blocked; isolated hosted environments pending |
| 31 | Prompt injection controls | E: local pattern tests; external agents pending |
| 32 | AI output validation and memory isolation | E/P: local consultative controls; real tenant boundaries pending |
| 33 | Automation sandbox / emergency stop | F: real executors disabled; emergency stop before any activation |
| 34 | Real-operation approval and double control | F: approvals in simulation only |
| 35 | SAST | F |
| 36 | DAST / authorised pentesting | F |
| 37 | SBOM and artifact attestation | F |
| 38 | Secret scanning | E: CI scanner |
| 39 | Tamper-resistant audit | F |
| 40 | Incident detection, backups, restore and recovery | F: hosted monitoring, encrypted backups and restoration drills |

Additional industrial gates: IT/OT segmentation, no direct machine-control
credentials in AI, review of changes to quality indicators, restricted
supplier records, approved SAP/ERP contracts, export authorisation,
confidential document isolation and fail-closed automation kill switch.

## Release sequence

- IND22-B: TOTP and offline recovery candidate implemented; separate schema, CI and visual/device verification pending. See [MFA pilot](ind22b-mfa-pilot.md).
- IND23: six-role RBAC with explicit grants for 28 modules, 200 classified legacy route/method pairs and a synthetic workflow boundary; legacy business data access remains blocked. See [RBAC pilot](ind23-rbac-pilot.md).
- IND24: explicit tenant registry, suspension/resume/terminal retirement with session revocation and per-session tenant/MFA verification in separate schema 4. See [Zero Trust pilot](ind24-zero-trust-pilot.md).
- IND25: dedicated disposable PostgreSQL schema with forced RLS, authenticated per-tenant login plus transaction-local context, SQL runtime isolation tests in CI. See [PostgreSQL RLS pilot](ind25-postgres-rls.md). Application adapter, operational migrations and per-endpoint isolation remain gated.
- IND26: separate offline schema 5 for synthetic-only credentials, per-tenant/purpose AES-256-GCM, explicit versioned key custody and transactional rotation. See [vault pilot](ind26-secret-vault.md). No service credentials or API routes mounted.
- IND27–29: audit, provider isolation, privacy operations, integrations,
  observability, backups and rollback. No external provider activation.
- IND30–31: threat-model review, ASVS traceability, independent security
  testing, staging TLS and release gate. Production requires explicit approval.

OWASP ASVS, OWASP API Security, OWASP GenAI Security and NIST are reference
frameworks, not a statement of certification. References:
https://asvs.owasp.org/
https://cheatsheetseries.owasp.org/cheatsheets/Password_Storage_Cheat_Sheet.html
https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
https://cheatsheetseries.owasp.org/cheatsheets/Session_Management_Cheat_Sheet.html

## IND22-A scanner follow-up (2026-12-28)

The Windows scanner reported the generic-api-key rule on the fixed synthetic
password fixture in tests/test_identity_core.py, introduced in commit
9809365b060bfac4bcce9748936dfa9acb4ab3df. The fixture was used only with a fresh
temporary local SQLite identity database, not as an application, cloud, or
production credential. Test passwords are now generated independently at run
time. Historical findings must still be reviewed; do not suppress scanner rules
or rewrite shared history to make the gate pass. Production remains blocked.
