# IND34-A — Synthetic signed document capacity baseline

The previous IND33 document evidence gate remains unchanged in scope
and is required to pass in CI before this capacity step. The benchmark
starts its own fresh local socket-only PostgreSQL cluster and independent
synthetic keys, tenants, families and record IDs. No staging or production
endpoint or credential is used.

## Workload

Eight sequential scenarios: one tenant versus a balanced two-tenant
distribution, each with 1, 2, 4 and 8 concurrent workers. Each scenario
contains 16 signed transactions: four initial approvals, four rejections,
four replacement approvals and four obsolescences. In the two-tenant
profile each tenant receives an equal mix. Fixture construction happens
before timing, and the first wave of workers starts through a barrier.

Each command creates a short-lived synthetic fixture proof just before
dispatch, using the in-process lab signer, then invokes the scoped
PostgreSQL writer through a separate psql process. Timing uses monotonic
nanosecond measurements around signing plus the SQL round trip. The
benchmark does not include MFA enrolment, HTTP, frontend rendering,
production network latency, external providers or the new one-shot
document signer/executor orchestration overhead.

## Evidence and acceptance

For each scenario, the report emits operation count, nearest-rank P50,
P95, P99 and maximum round-trip latency, scenario wall time, and completed
operations per second. The 16-sample P95/P99 are near the sample maximum:
these figures are descriptive laboratory baselines, not statistical
production SLO estimates. A generous 30-second per-command watchdog
is a test failure threshold, not a latency promise. The database still
enforces the 20-second signed-proof validity window.

All 128 signed transactions must commit; fixture and signed receipt totals,
revision totals, actual states, state versions and replacement bindings
are compared with exact expected results. No duplicate current revision
or residual draft is allowed. Any denied command, timeout, unexpected
receipt or state mismatch fails the benchmark.

The expected deterministic inventory is 8 scenarios, 128 signed decisions,
64 fixture decisions, 192 base receipts, 160 revision rows and 21
invariant checks. These are planned values until CI confirms them. The
benchmark produces no customer data and destroys the cluster on completion.
No cost or production throughput estimate is inferred from CI measurements.

Follow-up: longer workloads, repeated sampling, production-like service
separation, resource ceilings and reliability, recovery/restore exercises,
retention and route integration. Staging and production remain blocked.
