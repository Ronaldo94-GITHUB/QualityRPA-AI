# IND34-C2-A — Retenção persistida e inventário isolado

Escopo: migração exclusiva para cluster PostgreSQL descartável de CI. Guard de banco, sessão bootstrap, socket local, portas TCP desabilitadas e flag explícita. Sem staging, produção, API ou exclusão.

- Políticas por tenant com versões incrementais e valores sintéticos configuráveis.
- Eventos de retenção por registro com sequência incremental; ausência de evento significa retenção desconhecida.
- Escrita exclusiva de fixtures bootstrap; versões esperadas e lock por tenant rejeitam concorrência e alterações obsoletas. Sem UPDATE/DELETE concedidos a leitores.
- Dois novos logins técnicos, separados dos escritores e dos leitores de recibos, com registro de vínculo ativo e contexto obrigatório. RLS forçada nas tabelas e filtro de revisão por tenant.
- Função de inventário em único snapshot MVCC, última política e estado da retenção; sem paginação parcial. Ausência de política, inventário vazio, excesso de 4096 revisões e contexto não autorizado retornam nenhuma linha.
- A completude se refere apenas às revisões visíveis do banco sintético naquele snapshot; não prova referências físicas ou externas. O campo de autorização de revisão é sempre falso. O planejador IND34-C1 não autoriza descarte.
- Histórico de versões de políticas e retenções preservado, mas ainda sem assinatura ou trilha autenticada por humano. A fixture não representa autorização legal.

## Próximo gate

C2-B: autenticação dos operadores/revisores, separação de funções e aprovação vinculada ao snapshot, eventos imutáveis autenticados, expiração de planos e proteção contra mudanças entre revisão e ação. Nenhum descarte automatizado; nenhuma alegação de conformidade jurídica. Os testes reais SQL devem aprovar antes da próxima promoção.
