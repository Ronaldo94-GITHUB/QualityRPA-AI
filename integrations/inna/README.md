# QualityRPA / INNA — candidate contract INT-02

Status: synthetic offline pilot, not a live INNA interface. The independent
QualityRPA baseline remains at development/qualityrpa-v2 (accepted code
9820d63213e0222c876bfe4926dc17a46a0c8dff; evidence commit
2a983ce169517225e4a5c68f6f24b5a1bed4610e). This candidate is isolated on
integration/inna-qualityrpa-v1. No private INNA code or internal interface
specification is included in this public repository.

## Responsibilities and boundary

QualityRPA provides industrial observations. A future, separately authenticated
INNA adapter may consume a minimized advisory result and contextualize costs.
Each application retains its own authorization, records and tenant boundary.
The pilot is a deterministic calculation, not an AI-generated opinion, ledger
entry, invoice, budget authorization, payment or financial transaction.
There is no transport, persistence, user lookup, real integration or deployment.
The synthetic marker is a contract boundary, not a guarantee of provenance.

The versioned request and response schemas and two sample fixtures are here.
The offline implementation is in app/inna_loss_contract.py. It accepts only a
fixed allowlist of fields; no names, identifiers of individuals, bank details,
free text, credentials, company names or documents. The event identifier is a
synthetic UUIDv4 for future correlation, not an authentication credential.
Numeric values are explicit integers, with specified pilot caps. JSON Schema
describes shape and range; the Python validator additionally rejects floating
point values (even numerically integral), duplicate JSON keys, non-finite
constants, inconsistent times and counts, and production with no running time.
The first pilot supports whole minutes only; fractional industrial durations
must not be silently rounded. A future version can use integer seconds.

## Cost interpretation

All monetary values are nonnegative integer BRL cents to avoid float ambiguity.
The caller supplies both assumptions explicitly; zero means a cost assumption
of zero, not a verified absence of loss.

- Downtime = planned minutes - running minutes.
- Idle resource cost = downtime multiplied by idle resource cost per hour,
  divided by 60, rounded to the nearest cent (half up).
- Scrap material cost = declared scrap units times unrecoverable material
  cost per scrap unit. Unclassified units are shown separately and not priced.
- Total = sum of these two estimates, provided the manually chosen cost
  assumptions are disjoint (idle cost excludes the unrecoverable scrap material
  component). No inference from OEE, performance, opportunity cost or margin.
  No double-counting claim is made for unverified real inputs.

Synthetic example: 480 planned minutes, 420 running, 400 total, 390 good,
10 declared scrap; BRL 120/h of idle resources and BRL 15 per scrap unit.
Idle cost BRL 120, scrap material cost BRL 150, total BRL 270.
This is not an accounting valuation. No output authorizes anything; review
is mandatory and verified/action_authorized/autonomous_execution are false.

## Run

Use the existing project virtual environment; no additional dependency needed.

    python -m unittest discover -s tests -p test_inna_loss_contract.py -v
    python -m app.inna_loss_contract

The module reads only the checked-in synthetic fixture when run as a CLI.
It makes no calls to external APIs, no database writes and no secret reads.
Both schemas and the sample result are checked against the implementation.

## Gate sequence

1. INT-02: define schemas, fixture, deterministic model and contract tests.
2. INT-03: agree on the consumer contract and review the actual staging
   candidate separately. Design service identity with scoped/short-lived
   credentials, tenant binding from trusted server context, replay protection,
   rotation/revocation, TLS, bounded input and redacted audit trail.
3. INT-04: implement an adapter with explicit allowlisted destination and
   timeouts, authenticated service-to-service traffic, fail closed on errors,
   request idempotency, conflict on event ID reuse with differing payloads.
   Keep auth separate from event identity. No standalone QualityRPA key reused.
4. INT-05/06: exercise mocked then disposable local runtimes with synthetic
   tenants, positive and negative tests, duplicate/replay and cross-tenant
   denial, no leakage or unapproved financial/operational actions.
5. INT-07: stage only after separate INNA candidate and connectivity gates are
   satisfied, approvals recorded, rollback available and real-data sharing
   explicitly scoped and authorized.
6. INT-08: production remains blocked until independent explicit authorization
   and all production readiness gates; no deployment steps in this pilot.

Existing public QualityRPA CI runs on this branch as well as the independent
development branch, with no changes to deployment configuration or runtime.
The CI and Windows validation are separate gates; offline local tests do not
prove INNA or the authenticated runtime.

## INT-03 — offline service authentication prototype

The initial INT-02 CI run (52019449273) passed Linux and the Windows regression
and loopback smoke, but the Windows security scanner refused the new branch
because its local preflight allowed only development/qualityrpa-v2. The
integration candidate now permits precisely that existing branch plus
integration/inna-qualityrpa-v1, still rejecting dirty, detached, unapproved
and shallow checkouts and invalid HEADs. It records the audited branch;
the scanner itself, coverage, credentials filtering and gate remain enabled.

The new app/inna_service_auth.py module is an **offline candidate**, using
standard-library HMAC-SHA256 over a fixed domain, source, audience, proposed
HTTP method/path, key ID, trusted synthetic tenant, scope, timestamp, nonce and
the SHA-256 digest of the exact body bytes. The recipient uses constant-time
signature comparison, exact field validation, a maximum 8192-byte body,
a 60-second time window, registry-bound synthetic tenant and explicit
estimate-only scope. The proposed path is not registered in either real
application. There is no network listener, no real credential or payment.

The registry rejects invalid, revoked, expired and duplicate credentials,
including reuse of a key across IDs. It is an immutable-scope local snapshot
for tests; no live rotation/revocation control plane, KMS or issuer exists yet.
The demo generates a fresh cryptographically random 32-byte key in memory
and does not print it or the signature. Signatures provide integrity and
authentication in this mock, not encryption; TLS and production service
identity remain separate gates. Expected tenant is supplied by trusted
recipient test context, never accepted from the incoming request. This is
not proof of isolation between real users or businesses.

Replay defenses are bounded and thread-safe in a single process, claim nonces
only after validation, refuse capacity exhaustion instead of evicting live
entries, and reject backward time movement. A restart or another process
does not share nonce state. Real integration must use durable atomic replay
storage and authenticated event-level idempotency across workers, plus a
credential lifecycle, TLS, rate limits, operational monitoring and a
privacy/security review. A new nonce can sign the same event again; event
deduplication is not implemented here. No real data is allowed in the pilot.

Run on the existing Python environment:

    python -m unittest discover -s tests -p "test_inna*.py" -v
    python -m app.inna_service_auth

The CI includes this offline demo on the integration branch and continues
the original runtime regression and Windows security scanner. Successful
tests do not authorize routing to the actual INNA. Production stays blocked.

## INT-04A — disposable persistent connector and ledger

The local connector uses the INT-03 signature verifier with a receiver-side
SQLite replay guard. The new app/inna_synthetic_ledger.py pilot creates only
an explicitly named, exclusive new file in a trusted directory. Existing
files are checked for a dedicated application ID, schema version and
expected tables; the open-existing API does not initialize another database.
The CLI and tests use temporary directories and never access configured
QualityRPA or INNA database paths. No secret, signature, raw payload, account
or real financial data is stored. File identity is an accident-prevention
marker, not proof of file integrity against an attacker with disk write access.

- A write transaction with BEGIN IMMEDIATE and a unique (key ID, nonce)
  constraint makes replay claims atomic across independent connections on
  one host. Nonces remain until their inclusive validity bound passes.
  The persisted wall-clock high-water mark prevents rollback from reopening
  a purged nonce. Capacity exhaustion, database lock/unavailability and
  unexpected schema fail closed.
- A separate atomic write transaction keyed by trusted synthetic tenant and
  event ID stores the digest of canonical validated JSON and the deterministic
  cost result. A valid retry must use a fresh signed nonce. Equivalent JSON
  field order/whitespace returns the earlier receipt, with an explicit
  idempotent_replay flag. Reuse of the event ID with different validated data
  is rejected. Key rotation does not change event identity. Event IDs are
  retained without eviction in this bounded pilot; full capacity rejects
  new events, not already stored identical retries.
- The signature is over exact request bytes; the event digest is over
  validated canonical JSON. Invalid signatures do not claim nonces; a
  verified signature consumes its nonce before processing the contract.
- The two transactions intentionally are not one distributed transaction:
  if interrupted after nonce admission and before result commit, retry with
  a fresh nonce and same event. If result commit succeeded before response,
  retry gives the same receipt. No external side effects occur. This is
  local idempotency, not exactly-once delivery of a financial transaction.
- The result retains review_required=true and action_authorized=false.
  This pilot is only a mock consumer; it is not an HTTP listener and does
  not call INNA. The SQLite file stores synthetic advisory results in clear
  text; real personal/financial data, different hosts, fully durable
  distributed transport and production remain out of scope.

Run:

    python -m unittest discover -s tests -p "test_inna*.py" -v
    python -m app.inna_synthetic_ledger

The tests exercise reopening, a separate OS process, concurrent connections,
canonical retry, conflict, tenant and key rotation boundaries, capacity,
database locks, invalid schema, corruption and unrelated file preservation.
The next connector phase is a disposable loopback HTTP harness; after that,
the actual INNA adapter and staging identity can be designed against an
approved INNA candidate. No new external dependency or production change.

## INT-04B — real loopback transport (simulated receiver)

The standard-library app/inna_loopback_http.py module runs a disposable
HTTP receiver bound exclusively to 127.0.0.1 on an ephemeral port. It
does not mount any route in the existing application, contact the actual
INNA service, read runtime credentials or access existing databases.
The client accepts only a local port, not arbitrary URLs, proxies or
redirects. Both ends use socket timeouts and bounded bodies. The receiver
accepts the exact proposed POST path, exact JSON media type, and a
restricted header set; duplicate headers, extra tenant/forwarding headers,
transfer encoding and unsolicited content encoding are rejected. Tenant
context comes from the receiver configuration, never from request headers.

Authentication uses the existing synthetic service envelope over exact
body bytes. HTTP errors expose only generic messages: authentication 401,
event conflict 409, contract failure 422, unavailable ledger 503.
A fresh nonce permits an identical event retry; an old nonce remains
rejected after receiver restart with the same temporary SQLite ledger.
The client checks the bounded JSON response against the local deterministic
contract, rejects duplicate keys and altered output, and never performs
financial or industrial actions. This check is not cryptographic response
authentication. No raw request or credential is logged by the harness.

Run:

    python -m app.inna_loopback_http
    python -m unittest discover -s tests -p "test_inna*.py" -v

The CLI uses only synthetic fixtures, an in-memory random key and a
temporary ledger that is removed after the demo. It closes both listeners
before exit. The expected estimate is 27000 BRL cents. The tests cover
actual local sockets, a reopened database, tampering, malformed HTTP,
tenant mismatch, replay, duplicate events, lock failure and invalid peer
responses. This intentionally uses plain HTTP on loopback, not TLS,
and its socket timeouts are not a production-wide request deadline.
The harness is not a deployable HTTP service, nor does it establish real
tenant identities or prove distributed or staging security. The next
gate is a separately reviewed INNA-side staging boundary, including
TLS, credential lifecycle, authenticated tenant context, minimized data
contract, audit and denial tests. No production promotion is allowed.

### INT-04B — bounded graceful close on early rejection

Windows local integrated regression reported an intermittent WinError
10053 on the wrong-path rejection, even though the focused suite and
previous Windows/Linux CI passed. An early rejection may leave unread
request bytes, and closing such a socket can reset TCP before the caller
receives the error. The candidate now half-closes the write side, then
discards pending input up to 16384 bytes with a single absolute
1-second deadline, always closing the connection in the end. No drained
bytes are interpreted, accepted, persisted or logged. The response
status and authentication, body limits, tenant constraints and
idempotency checks are unchanged. Excess data or a faulty peer may
still cause a connection error, which remains fail-closed.

Tests keep the exact 404 assertion, exercise 25 repeated wrong-path
requests and a body sent after the rejection response, and verify the
drain byte cap, absolute deadline and timeout cleanup. No test retries
or exception-to-success conversions are used. This is a transport
stability correction for the disposable loopback harness, not a
production-networking guarantee.
