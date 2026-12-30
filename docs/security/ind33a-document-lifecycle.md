# IND33-A — expanded SGQ document decisions, offline design candidate

Baseline: IND32-D6 commit f163dd90315a5f92f9358da7f2dea20c17b22190,
workflow 52707173289 both jobs successful, 130 identity/regression tests,
39 subtests, 201 consolidated real disposable lab cases and 23 additional
D6 real process lab cases. The prior security and release boundaries remain.

This is a **pure synthetic domain planner**, not an operational API or
database migration. It expands the decision contract to match the existing
`app/quality_audits.py` states at the baseline commit:

| Command | Expected state/version | Destination state/version |
|---|---|---|
| doc-approve | rascunho / 1 | vigente / 2 |
| doc-reject | rascunho / 1 | rejeitada / 2 |
| doc-obsolete | vigente / 2 | obsoleta / 3 |

The version here is a synthetic state-transition counter, not the legacy
document's revision number. The candidate accepts an already-provided
synthetic review binding (not verified authentication). A human acceptance
of the **reject-document operation** is distinct from a human rejecting a
request. Only accepted review intents of their exact command are modeled.
The stricter pilot policy requires the requester to match the original author
and the reviewer to be independent. Other review operations deny.

Immutable proposed receipts bind tenant, record, command, expected version,
intent, identity instance, acceptance tag, requester, reviewer, source and
destination. A SHA-256 correlation digest catches inconsistent event fields;
it is not a signature. Reconstructing history checks order, duplicate
intent, immutable author, allowed state/version and receipt binding. Exact
replay returns original receipt and latest reconstructed snapshot without
appending events; altered reuse denies. Same record and intent in separate
tenants remain distinct. All output is explicitly non-persisted and not
execution authorization.

**Scope limitations:** one synthetic document revision per record; no
legacy document family/revision creation, unique-current-revision replacement
(`substituida`), monotonic business dates, document contents or real data.
The next phase must model family-level constraints and transactionally
bind replacement if required, extend signed approval to include command
and state/version, adapt the D3-D6 gates, enforce PostgreSQL RLS and immutable
receipts, and test concurrent transitions and recovery. The existing D6
write path still only accepts doc-approve version 1. The new planner cannot
authenticate, sign, grant, write, dispatch, or change any route.

Staging and production blocked; historical scanner and independent security
review still pending.
