# Microsoft runtime plan — synthetic data only

Status: local contract, not imported or deployed. Preserve the original connector.
Configure an authorized HTTPS host reachable by the tenant before import. Never expose the local development server or commit a key. Confirm connector licensing, DLP and tenant policies first.

## Copilot Studio
Create a test agent, add the custom connector action consultarAgenteQualidade, collect setor, tipo_ocorrencia and descricao from synthetic examples. Display triagem.prioridade and sugestao as advisory only. Do not enable operational actions. On errors stop and refer to a human.

## Power Automate
Manual trigger with the same three fields; invoke consultarAgenteQualidade using a protected connection. Require successful HTTP 200 and aprovacao_humana=true and execucao_autonoma=false. Start and wait for an approval assigned to an authorized reviewer configured in the tenant. On approval record a recommendation for separate review only; on rejection, timeout, failure or unexpected output stop. No ERP writes. Do not accept a reviewer name supplied by the caller as authentication.

## BPMN process specification
Start -> collect synthetic occurrence -> advisory API service task -> exclusive gateway (valid response?) -> human approval user task -> exclusive gateway (approved?) -> record advisory outcome -> end. Invalid response, rejection, timeout and exception branches terminate without operational action.

## Evidence
Record run ID, outcome, elapsed time and approval status without raw descriptions or secrets. Measure successful runs / total runs and median elapsed time; no claimed savings until measured. Actual tenant execution and approval identity verification remain pending.
