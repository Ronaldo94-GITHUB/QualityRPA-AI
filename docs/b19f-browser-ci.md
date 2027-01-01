# B19-F-R1 — isolated CI browser lab

This dedicated lab follows B19-F preparation, without moving the reconciled security branch or cancelling any of its jobs. Uses the already available browser on the Ubuntu runner if present; missing or unusable browser fails closed. No new browser package installation; no additional browser driver or npm dependencies. Only the existing reviewed project lock is installed. Browser product and runner executable checksum are logged; this is not a pinned browser distribution and does not certify browser supply chain.

Node communicates with Chromium through its private inherited CDP pipes, not exposed remote debugging ports. Chromium retains its default sandbox; no disable-sandbox flag. The integration key is randomly seeded for the disposable loopback backend and transferred over stdin, never added to command-line arguments. The browser test uses real HTTP responses, GET-only origin and route restrictions, desktop/mobile portal checks, real 200/401 responses, synthetic indicators, navigation and storage checks. No credentials of customers, production, staging, external API connection, or deployment. Existing Playwright runner remains optional.

The legacy portal is a synthetic read-only integration-key demonstration. Passing this lab cannot certify real HTTPS deployment, individual MFA/RBAC, external controls, historical scanner occurrence, or Linux vulnerability audit. Staging and production remain blocked.

Local tests validate only the CDP route policy, private-pipe framing/error handling (six Node tests), and syntax. The actual end-to-end test requires successful CI execution on the exact new candidate.
