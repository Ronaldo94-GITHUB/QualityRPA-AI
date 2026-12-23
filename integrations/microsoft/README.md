# Microsoft integration — development only

The Swagger 2.0 file is a connector template, not an installed connector. Configure the host only after an authorized HTTPS endpoint or supported gateway is available. Do not publish the current local API directly. Check tenant licensing and connector policies first.

## Power Automate
Use a manual test trigger with synthetic data, invoke classificarOcorrencia through a configured custom connector, then create an approval for a designated human reviewer. Rejection, timeout, connector errors or missing approval must stop the workflow. No operational action is authorized by this API. Store the key in the connector connection, never in source code or flow exports.

## Copilot Studio
Add the configured connector action to a test agent. Collect only setor, tipo_ocorrencia and descricao; use synthetic data. Present the result as a rule-based recommendation requiring human review. Do not claim the triage engine is an LLM. Do not grant the agent operational write actions.

## Acceptance
Validate 200, 401, 422 and 503 responses, review requirement, rejection and timeout behavior, and absence of credentials in exports. Real Microsoft execution remains pending tenant access, licensing and secure connectivity.
