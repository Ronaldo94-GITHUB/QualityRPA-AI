# IND34-C1 — Revisão de retenção documental

Escopo: piloto independente, exclusivamente dados sintéticos e planejamento offline. Não há endpoint, acesso a objetos, migração, exclusão, publicação ou integração com INNA.

O chamador fornece um inventário de um único tenant, uma política versionada, uma data de corte e os indicadores explícitos de completude e autorização para revisão. Os períodos em dias são configuráveis por estado terminal, não valores legais ou recomendações de conformidade. O exemplo dos testes usa 30/60/90 dias **somente para simulação**. O prazo é contado a partir da última mudança registrada.

| Condição | Decisão |
|---|---|
| Rascunho ou vigente | Preservar |
| Retenção ativa ou desconhecida | Preservar |
| Prazo não encerrado | Preservar |
| Inventário não confirmado ou revisão não autorizada | Preservar |
| Referência compartilhada com revisão não elegível | Preservar |
| Demais estados terminais com todas as condições atendidas | Candidato à revisão humana |

Inventário inválido, tenant divergente, duplicidade, versões incompatíveis, datas inválidas e lacunas na sequência de revisões são recusados. O plano tem SHA-256 determinístico vinculado à política, inventário, indicadores, data e decisões; não é assinatura nem prova de autenticidade. Metadados, recibos assinados e trilhas de auditoria permanecem fora de qualquer mecanismo de descarte.

## Limites e próximo gate

- A completude e autorização são declarações do chamador; o planejador não as autentica. Não autorizar destruição com base neste plano.
- O identificador de conteúdo é sintético e tenant-scoped. A propriedade do objeto físico e possíveis referências externas não estão verificadas.
- IND34-C2: construir inventário transacional, isolamento RLS, retenções persistidas e papéis de revisão; validar snapshot, integridade e concorrência. Não implementar exclusão.
- Qualquer descarte futuro exigirá política aprovada pelo responsável, análise das obrigações aplicáveis, retenções legais, aprovação humana, evidência autenticada, revisão de backups e tratamento de referências físicas. A etapa não certifica conformidade com LGPD.
