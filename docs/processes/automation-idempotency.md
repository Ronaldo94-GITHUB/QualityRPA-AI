# Idempotência do Automation Center

Escopo: simulação local, com a mesma chave de integração existente. Uma decisão
registra apenas a simulação; não autoriza nem executa uma ação operacional.

- Um `request_id` representa uma solicitação, com todos os campos validados da
  ocorrência e o prazo original. Campos textuais têm a normalização já definida
  pelo modelo de entrada. A mesma solicitação retorna o mesmo ID após reinício
  ou encerramento; o prazo não é renovado.
- Reutilizar o identificador com outro conteúdo retorna HTTP 409, mesmo quando a
  classificação de prioridade permanecer igual.
- A transação SQLite serializa criações concorrentes e as decisões. Somente a
  primeira decisão válida é registrada. A expiração é verificada após a
  aquisição do bloqueio de escrita.
- O banco mantém uma impressão digital versionada com salt aleatório por
  registro, sem guardar os textos da ocorrência. Isso não é criptografia e não
  impede que um atacante com acesso ao arquivo tente adivinhar dados. Use apenas
  dados sintéticos neste ambiente.
- Antes da atualização, faça backup SQLite. A migração adiciona uma coluna
  anulável; histórico, estados e identificadores existentes permanecem intactos.
  Solicitações antigas não têm impressão digital, portanto a reutilização do
  `request_id` antigo retorna 409. Não tente recriar automaticamente esses
  processos: consulte o histórico e use o ID de processo existente.
- Em caso de falha de rede, repita o mesmo identificador e payload. Não gere
  identificadores novos automaticamente para tentar contornar conflitos.

A migração não requer serviços externos, eliminações de registros nem execução
em produção.
