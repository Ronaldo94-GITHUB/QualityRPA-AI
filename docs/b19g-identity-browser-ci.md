# B19-G — authenticated real browser pilot

An isolated acceptance lab based on successful B19-F (run 53161254220). Does not move the reconciled security branch or alter application sources.

Three freshly provisioned synthetic users in two tenants, independent browser contexts, real Uvicorn on an ephemeral loopback port, real TOTP factor, replay refusal, module scope, analyst create and submit, analyst self-review denial, reader denial and cross-tenant empty list, manager review, server-side revocation and old bearer refusal, logout and browser storage checks. Every write is restricted to the existing synthetic zero-trust pilot; operational data gate is kept blocked. Secret values are generated per run and carried over stdin, not output or retained in evidence. No browser install; only the runner browser if present and the existing reviewed project locks. No new npm or Python dependencies.

No certification of production, staging, public HTTPS or independent external controls. Historical scanner review still pending. B19-F evidence remains valid only for its exact head. This lab needs a successful real CI run on its own candidate head.

STAGING_DEPLOYMENT=BLOCKED
PRODUCTION_PROMOTION=BLOCKED
