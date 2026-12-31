# B19 — Supported deployment profile
Decision confirmed by project owner: Linux server and browser access on Windows.
Status: candidate only; staging/production blocked.
Server baseline for CI: Ubuntu 24.04 x64, CPython 3.12.10, reviewed Linux wheel lock.
Windows: browser/client access. Windows server-native custody and POSIX file controls are not certified or supported by this profile. No native Windows server tests were removed or marked as passing.
Linux full server regression retains all original tests; Windows checks frontend fixtures only, not a browser E2E session. Actual browser E2E over HTTPS in approved staging remains mandatory, including MFA, RBAC, tenant boundaries and access revocation.
Windows-native local agents or RPA executors may require a separate platform contract, security implementation and validation; they are not included here.
The failed native-Windows run 52970518607 remains historical evidence (1361 passed, 89 failed, 2 errors, 5 skipped). Targeted SQLite cleanup fixes on run 52973776747 passed 12 tests and 3 subtests, without altering POSIX security assertions.
The historical Git scanner finding was categorized as a test path, not validated as synthetic; no secret, exact path or commit is published in logs. Scanner gate still blocked pending review.
