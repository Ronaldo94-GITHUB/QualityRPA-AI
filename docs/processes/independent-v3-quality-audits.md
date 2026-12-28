# IND08 — Auditorias, 5S e controle documental (simulação local)

Configure `QUALITYRPA_SGQ_AUDIT_PATH` com arquivo SQLite exclusivo fora do
repositório, distinto dos demais módulos. Sem configuração, o módulo está
desabilitado. A página `/auditorias-qualidade` acessada pelo dashboard ou NC
usa apenas a chave de integração local em memória.

## Controle documental
- Metadados de POP, instrução, formulário e política: código e setor fictícios,
  autor declarado, número de revisão, referência de conteúdo DEMO e data.
  Nenhum arquivo, anexo ou texto real é armazenado.
- Revisões sequenciais 1–20, até 200 documentos. Tipo e setor fixos;
  um rascunho e uma vigente por código. Revisão vigente continua válida no
  registro demonstrativo até aprovação de outra ou declaração de obsolescência.
- Aprovação/rejeição explícita por revisor declarado diferente do autor.
  Aprovação substitui a vigente anterior atomicamente; versões substituídas,
  rejeitadas e obsoletas permanecem no histórico. Não há edição de conteúdo,
  rollback automático nem liberação operacional. Datas não decrescentes por
  documento. Paginação ordenada por código e revisão decrescente.

## Auditorias e 5S
- Planejamento de auditoria interna (seis critérios demonstrativos) ou 5S
  (cinco sensos). Checklist congelado no planejamento; opcional referência
  à revisão então vigente do mesmo setor, mantida mesmo após substituição.
  Não representa norma ISO completa nem conteúdo real de documento.
- Auditor declarado registra todos os itens uma vez, com evidências fictícias.
  5S exige cinco itens aplicáveis; auditoria interna admite não aplicável com
  referência e ao menos um item aplicável. Nível de conformidade = conformes /
  aplicáveis; sem classificação automática por faixa ou certificação.
- Achados não conformes podem vincular uma NC IND07 existente do mesmo setor,
  consultada por leitura. Vínculo opcional; não valida a causa ou evidência,
  nem cria, altera ou fecha NC. Não há atomicidade entre bancos independentes.
- Estado planejada → em revisão → encerrada ou rejeitada; cancelamento de
  planejada/em revisão. Revisor declarado distinto do auditor. Aprovação do
  relatório significa apenas encerramento demonstrativo, mesmo com achados.
  Relatório rejeitado permanece registrado; nova inspeção requer novo código.
- Indicadores separam revisões por estado, auditorias por estado, planejadas
  atrasadas e conformidade ponderada pelos itens aplicáveis **somente** de
  relatórios encerrados, separada por tipo. Não é certificação ou resultado
  agregado real. Limite de 300 auditorias.
- Idempotência por código/revisão e ID de operação, transições com comparação
  de estado e histórico paginado (decisões/inspeções). Referências de criação
  ficam nos próprios registros versionados.

## Limites e rotas
`/api/v3/sgq/documentos`, `/documentos/decisoes`, `/auditorias`,
`/auditorias/detalhes`, `/auditorias/inspecoes`, `/auditorias/decisoes`,
`/historico`, `/indicadores`. Chave compartilhada e códigos DEMO não são
identidade individual, RBAC, segregação real de funções, assinatura digital
ou trilha inviolável; SQLite não tem criptografia. Não usar dados reais.
Não há execução operacional, integração INNA, contato externo ou produção.
Homologação visual pendente; testes unitários, HTTP e smoke usam dados descartáveis.
