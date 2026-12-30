# IND32-B — laboratório de armazenamento NC/SGQ

Base IND32-A: 40d0c94905681c91daa4ab6e2856281be79717b5. Branch de design separada. Sem merge ou autorização de staging, produção, banco cloud, dados reais, execução de processos ou integração INNA. O gate histórico da IND31-C permanece independente e bloqueante.

## Banco sintético

A migração reutiliza exclusivamente o cluster descartável IND25, com socket Unix privado, SCRAM, papéis restritos e registro de empresas vinculado ao login PostgreSQL autenticado. Exige nome do banco, login bootstrap, ausência de rede TCP, registro de tenant e marcador explícito novo.

- records: tipos nc, document e audit, identificadores sintéticos, estado inicial calculado e versão 1.
- audit_links: vínculos de auditoria a NC/documento via chaves compostas contendo tenant e tipo.
- events: recibos de criação e vínculo gerados por triggers com identidade de tenant derivada do login e RLS forçada; operação única por tenant. Conflito causa rollback do registro/vínculo e evento, não replay bem-sucedido.
- Todas as três tabelas possuem RLS forçada; runtime tem leitura e INSERT limitado nas tabelas registros/vínculos, mas não UPDATE, DELETE, TRUNCATE, DDL ou escrita direta de eventos. O laboratório testa contexto ausente, vazio, forjado, suspensão, conflitos, rollback e ausência de referência cruzada.

A camada é intencionalmente inicial: não implementa estados posteriores, histórico de revisões, PPM, RBAC por usuário, MFA, idempotência com resposta de replay, nem autorização humana real. Um login sintético por tenant é reutilizado do IND25, não é arquitetura IAM operacional. O administrador de banco continua fora da fronteira de runtime. Não há operação comercial ou API nova.

## Validação

16 testes de design IND32-A e 8 testes estáticos/estruturais da IND32-B aprovados localmente. O ambiente local não tem binários PostgreSQL; o executor contém 43 casos de comportamento e dois controles de migração (45 ao todo), a serem executados no novo workflow isolado de GitHub Actions. Esses testes de estrutura não certificam a migração real. O workflow só dispara na branch de design, usa checkout read-only e encerra o laboratório descartável. Nenhum resultado desse workflow autoriza ambiente operacional.

Próximo: observar o CI real do mesmo SHA, corrigir eventuais falhas; somente depois projetar IND32-C com principal autenticado, concessões por módulo e decisão humana por operação atômica. Staging e produção BLOCKED.
