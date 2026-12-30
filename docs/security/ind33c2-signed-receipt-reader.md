# IND33-C2 — Scoped PostgreSQL reconciliation

The new disposable-cluster migration grants only the existing dedicated
receipt-reader logins execution of one exact-intent function. The function
joins the base and signed historical receipts, uses forced tenant RLS and
explicit tenant predicates, and does not read keys or current document
state. Writer logins cannot call it; readers cannot mutate or access raw
tables. No new application endpoint or network access is introduced.

The adapter performs an authorization preflight and receipt observation in
one repeatable-read read-only transaction, with row security checked and
a statement timeout. Missing/forged/suspended context is unavailable,
not a missing receipt. Returned data is parsed against a closed receipt
grammar and compared with the authenticated review in the C1 coordinator.
The exact historical receipt digest protects later observations from
alteration, while no receipt is treated only as a point-in-time absence.

The disposable integration matrix prepares real synthetic MFA approvals,
then injects failures before dispatch and after successful database commit.
The lost-response fault is simulated at the transport boundary, not by
breaking an actual network connection. Reconciliation never dispatches.
It also tests independent tenant IDs with the same intent, historical
observations after a later supersession, retired/revoked signing keys,
expired review, suspended tenant, least-privilege access, reopening the
signed checkpoint and detection of explicitly simulated privileged
receipt alteration or loss.

Separate reader/writer credential objects and separate PostgreSQL client
processes are used. The test coordinator still contains both objects and
the signer; new-domain service-process isolation is a subsequent
certification requirement. The test suite uses synthetic accounts only.
The privileged receipt corruption fixture is for detection testing, not
an operational recovery feature. No production credential, new service,
staging deployment or production promotion.
