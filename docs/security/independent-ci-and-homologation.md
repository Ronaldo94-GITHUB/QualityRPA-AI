# Independent QualityRPA V2 verification pipeline

The public repository's development/qualityrpa-v2 branch uses standard hosted
Windows and Ubuntu runners on pushes. This is **CI only**, without any
deployment, release publishing, external AI, INNA connection, real data or
service credentials.

- Checkout and setup-python are pinned to commits from their official
  repositories, checkout does not retain credentials, and workflow permission
  is contents: read. Checkout includes the full available ref history.
- Both runners use Python 3.12.10, matching the tested local Windows baseline.
  The pip 26.3.1 bootstrap wheel has a verified PyPI SHA-256. The constraints
  reproduce reported audited dependency versions except typing-inspection,
  which is constrained to >=0.4.4 because both CI runners reported the fresh
  Pydantic 2.14.4 metadata requires this version floor. The resolved CI
  environment is inventoried and audited; no local installation is changed.
  Project dependencies are version-pinned, not a per-wheel hash-locked
  supply chain.
- Both runners run syntax checks, the full pytest regression, and actual
  Uvicorn loopback smoke tests with disposable SQLite files and synthetic data.
  The Windows runner also executes the dependency/secret audit against the
  installed packages and its available Git history. No raw scanner reports
  are uploaded. Scanner findings or incomplete scans fail the job.
- A passing workflow applies to its specific HEAD, runtime and scanner scope.
  It does not certify the Python interpreter, infrastructure, or public
  deployment. Keep the branch and exact verified HEAD for the release record.
- Local audit evidence from commit 1aa52fea23ec71d864d1f03852d16fabf75d24ec:
  386 tests, 64 subtests, pip 26.3.1, 29 dependencies audited, zero reported
  vulnerability/secret findings in the scanned scope, clean worktree.
  The CI configuration is a new commit and requires its own verification.

## Manual visual acceptance (Windows)

Use only the local server at http://127.0.0.1:8000, existing local database
and synthetic data. Do not share the integration key or any real data.

1. Dashboard: calculate an industrial indicator, verify result and history.
2. Automation Center: enter the key, consult process history, change status
   and priority filters, inspect indicators and export CSV and XLSX.
3. Open the native Excel file: verify the Histórico, Indicadores and Resumo
   gerencial sheets; filters, frozen header, chart, timestamps in Brasília,
   and matching counts for the exported scope. Check an empty filtered export.
4. Intelligence Center: verify local response, human review/no autonomous
   action and a blocked synthetic prompt. No external provider is enabled.
5. Record evidence without credentials. Do not mark visual acceptance PASS
   merely because HTTP tests or the XLSX round-trip passed.

## Release boundary

Independent local demonstration certification requires a green CI run on the
same candidate and validated visual acceptance. Exposing the legacy API,
multi-user authentication, tenant isolation, encryption at rest, external
Microsoft/INNA integration, deployment and production authorization remain
outside this local certification scope. Production promotion stays blocked.

Official references:
- https://docs.github.com/en/actions/concepts/billing-and-usage
- https://docs.github.com/en/actions/reference/security/secure-use
- https://github.com/actions/checkout/releases/tag/v7.0.1
- https://github.com/actions/setup-python/releases/tag/v7.1.0
- https://pypi.org/project/pip/26.3.1/
