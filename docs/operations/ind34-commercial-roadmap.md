# QualityRPA-AI independent pilot — commercial gates at IND34-C3-B9

Scope snapshot 2026-12-30. This is a roadmap, not a completion certificate.
The current commercial acceptance contract inventories 28 modules, 238
module-level controls and nine global controls. Inventory is not proof of
implementation or test completion.

| Milestone | Required evidence |
|---|---|
| Independent industrial pilot | Preserve module catalog, quality methods, and route permissions |
| Local security and recovery | Exact-candidate regression, tenant isolation, dual approval, encrypted backup, audit |
| Secure operations | Mandatory audited configuration, incident reconciliation, trusted clock, external independent anchor/witness, secret management |
| Staging | Controlled environment, authenticated roles and MFA, TLS, privacy, availability and tested recovery |
| Integrations | Per-provider contracts, authentication, sandbox ERP/RPA/AI boundaries and no unapproved side effects |
| Module acceptance | Per-module evidence for every control in the candidate's contract |
| Independent review | Global controls: CI security, security assessment, privacy, observability, commercial acceptance |
| Release | Human review and explicit promotion authorization; no automatic production deployment |

The local pilot does not certify all 28 workflows for commercial use.
Any later staging must use synthetic data and explicit authorization.
