# IND07 — Gestão de não conformidades e CAPA (simulação)

Configure `QUALITYRPA_NC_PATH` com um arquivo SQLite exclusivo fora do
repositório. A página `/nao-conformidades`, acessível pelo dashboard industrial,
usa a chave de integração local somente em memória. Todas as referências são
códigos fictícios DEMO-, sem anexos, texto livre, dados pessoais ou arquivos reais.

## Fluxo
- Registro com setor, processo, origem, severidade, prazos, amostra e quantidade
  não conforme. Meta PPM fica abaixo da taxa inicial.
- Investigação por ciclo com método escolhido (5 Porquês, Ishikawa, 8D ou PDCA),
  categoria de causa e referências de evidência declaradas. Cinco Porquês exige
  cinco referências distintas. Investigador distinto do reportante.
- Plano de ação 5W2H, com responsável, prazo, custo centavos BRL e referências
  sintéticas. Aprovação explícita exige pelo menos uma ação corretiva e uma
  preventiva, revisão declarada distinta dos planejadores, executores,
  investigador e reportante. Limite de vinte ações por ciclo.
- A execução é registrada apenas como conclusão fictícia com referência e
  responsável declarado correspondente à ação. Todas as ações precisam estar
  concluídas antes de enviar à verificação.
- Verificador declarado distinto dos anteriores (inclusive aprovador). A amostra
  de verificação não pode ser menor que a amostra de referência. Comparação
  exata em inteiros: não conformes × 1.000.000 <= meta PPM × amostra.
  Se atende, encerra o registro demonstrativo; se não, abre novo ciclo de
  investigação, preservando registros anteriores. Após cinco ciclos, resultado
  ineficaz e não encerrado como aprovado. Não há teste estatístico, prova
  independente da eficácia ou certificação de conformidade.
- Datas de eventos não decrescentes; ações podem ter prazo posterior ao prazo
  da NC, sem remover o atraso do indicador. Cancelamento explícito de ativos.
- Histórico de investigações, ações e decisões com CAS de status/ciclo e
  identificador de operação idempotente; cadastro por código, limite 300 NC.
  Indicadores por status, ativos atrasados e contagem de verificações por
  resultado (não taxa de conformidade industrial).
- `/api/v3/nc/ferramentas` reaproveita os modelos PDCA, 8D, Ishikawa,
  Cinco Porquês e 5W2H existentes para projetar referências estruturadas.
  8D/PDCA são parciais, sem preenchimento automático de fases ou validação
  externa de causas/evidências. Não interpreta referências como texto técnico.
- APIs autenticadas pela chave compartilhada em `/api/v3/nc`, com subrotas
  `/investigacoes`, `/acoes`, `/acoes/conclusoes`, `/transicoes`, `/detalhes`,
  `/ferramentas`, `/historico`, `/indicadores`. Identificadores declarados
  **não** são identidade autenticada, RBAC ou segregação real de funções.
  Não há multi-tenant, criptografia do SQLite, workflow operacional ou mudança
  automática de estoque, compras, equipamento, ERP ou INNA.
- Testes unitários, HTTP e smoke em loopback com dados descartáveis. Homologação
  visual, revisão operacional e produção permanecem pendentes.
