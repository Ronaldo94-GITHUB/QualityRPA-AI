# Local dependency and Git secret audit

Run from the clean development/qualityrpa-v2 repository on Windows x64:

    .\.venv\Scripts\python.exe scripts/local_security_audit.py

The executor requires internet access for the free, pinned audit tools and
public Python package advisories. It does not enable external AI, perform a
deployment, edit requirements, fix packages automatically, or rewrite Git
history. The project venv is inventoried before and after.

- pip-audit 2.10.1 runs in a disposable separate venv and queries the public
  PyPI vulnerability service for the installed project package names/versions.
  Strict mode and exact inventory reconciliation prevent a clean result from
  skipped dependencies or a partial report.
- Gitleaks 8.30.1 Windows x64 is downloaded from its official GitHub release.
  Archive length and published SHA-256 must match before executing.
  Default rules are used, without a baseline, project ignore file, or
  inline gitleaks allow comments. The tracked current files are copied into
  a disposable directory and all locally reachable Git refs are scanned.
  A shallow repository or unsupported tracked path blocks the audit.
- Raw scanner reports and tool venv are temporary. The persistent JSON
  under LOCALAPPDATA/QualityRPA-AI/security-audits contains package,
  vulnerability IDs, fix versions, and finding rule/file/line/commit
  metadata only. Never paste raw match or secret values. Scanner process
  output is not echoed and credential environment variables are not passed.
- PASS means no findings in the completed scanner scope, not that the
  project has no vulnerabilities. REVIEW_REQUIRED means candidate findings
  must be investigated (including possible synthetic fixtures).
  INCOMPLETE means a tool, network, coverage or read check failed.
  Neither findings nor errors are silently treated as PASS.
- Scope excludes untracked/ignored local secrets, inaccessible remote refs,
  binary/encoded data not supported by the default scanner rules, and
  unknown vulnerabilities. The production gate remains blocked.
- Exit 0: all requested scanner results clean and project unchanged.
  Exit 2: findings require investigation. Exit 3: incomplete or precheck error.

Tool references:
- https://pypi.org/project/pip-audit/2.10.1/
- https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1
- https://api.github.com/repos/gitleaks/gitleaks/releases/tags/v8.30.1
- https://github.com/gitleaks/gitleaks
