# IND34-C2-B2 — Inventário versionado com revisão MFA

Escopo: PostgreSQL descartável, socket Unix privado sem portas TCP, identidade SQLite isolada e dados sintéticos. A migração 002 é guardada e aditiva; preserva a função C2-A. O novo leitor obtém política, revisões, estado e versão de retenção em uma única instrução MVCC. A versão zero representa ausência de evento. Nenhuma autorização de revisão é emitida pelo banco.

O transporte dedicado configura dois logins de leitura distintos, sem credenciais bootstrap ou escritor, usando transação REPEATABLE READ READ ONLY, prazo de consulta e ambiente restrito. A resposta é recusada quando o contexto, formato, tenant, versão, cardinalidade ou indicadores não satisfazem o contrato. O fluxo autenticado C2-B1 consome esse inventário sem receber parâmetros SQL do usuário.

O laboratório testa isolamento, permissões negadas, MFA novo, observação do aceite, mudança concorrente de retenção com retorno ao estado anterior, mudança de política antes da decisão, revogação do leitor e preservação do histórico. Verificar a execução real do CI antes de declarar certificação.

## Limites

O teste usa contas e períodos sintéticos; não há integração com serviço real, endpoint, publicação ou autorização de descarte. PostgreSQL e SQLite não formam uma transação distribuída. A observação de aceite confirma o snapshot observado naquela leitura, não garante que o inventário permaneça invariável depois dela. Completude é restrita ao banco observado e não certifica propriedade de objetos físicos ou referências externas. Não constitui comprovação de conformidade jurídica.

Próximo gate: evidência durável e reconciliação de revisões, incluindo checkpoint independente, revogação operacional e testes de recuperação; descarte continua bloqueado.
