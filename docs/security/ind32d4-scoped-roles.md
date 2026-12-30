# IND32-D4 — segregated SQL logins and purpose-specific clients

D4 is a fresh private socket lab only. No operational routes, external database,
production or staging. All other independent labs remain unchanged.

- Existing writer logins lose membership of generic qrp_runtime, including
  inherited table access, legacy CRUD, and role switching. Each has only the
  fixed D3 signature-verified approval function and required schema/connection.
  The existing original tenant login check is unchanged. Bootstrap provisions
  synthetic fixtures before this restriction; no runtime create path in D4.
- Two separate restricted receipt logins have independent random SCRAM
  credentials, private mapping and a dedicated read-only security-definer
  function. They cannot run the writer, read base receipt/key tables directly,
  execute key admin functions, or switch to writer roles. The exact intent
  function resolves tenant through its own session-login mapping with tenant
  and reader active checks plus RLS. It returns one exact receipt at most.
- The app uses a trusted writer adapter and a read-only repeatable-read
  reconciliation adapter. Each ScopedSocket receives only its own service's
  two synthetic tenant credentials (not the other purpose or bootstrap).
  Each psql subprocess gets only the selected login's credential and
  an allowlisted environment. The local app identity checks still govern who
  may request receipt reconciliation. Reader suspension does not stop writer;
  tenant suspension stops both.
- This tests separate database login permissions and client-level credential
  scoping, not OS/container/process isolation: the test orchestrator contains
  all fixture keys and bootstrap access. Each service client can choose either
  of its two known tenant logins. A compromised application or OS process may
  reach credentials/other tenants. The SQL reader can query any known receipt
  ID within its own tenant; end-user reviewer authorization remains in app
  identity store. There is no network service, mutual TLS, external KMS,
  dedicated signer process or administrative service separation yet.
- D1/D2/D3 limitations remain: symmetric signing, lifecycle metadata but no
  independent audit anchor, logical removal only, no distributed commit,
  explicit read-only reconciliation, only SGQ approval. Further process
  isolation, production secret distribution, independent audit and staging
  are release gates.
