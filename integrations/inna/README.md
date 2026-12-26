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
