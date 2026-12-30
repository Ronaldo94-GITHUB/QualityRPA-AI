# IND32-C2 — observação de alvo real no PostgreSQL descartável

Base a3446426644d59d1bfeff2332db07f348cb648f6. IND32-C1 CI run 52698482523 com ambos jobs aprovados. Esta fase é somente laboratório sintético, sem operação comercial, staging, produção, integração INNA ou dados reais.

## Implementação

Novo esquema SQLite 12 e domínio criptográfico próprio. QualityTargetStore conserva as verificações C1 e expõe somente observação do alvo, chamada com sessão do revisor e identificador de intenção. Não recebe tenant, ator, papel, estado, versão ou resultado de consulta do cliente. Reconstitui a aceitação a partir da auditoria assinada, revalida principal, papel, grants, geração do solicitante, expiração e revogações posteriores. Intenção inexistente, pendente, rejeitada, expirada, de outra empresa ou de outro revisor não dispara leitura.

A dependência de leitura é confiável e escolhida pelo servidor; SocketTargetReader é implementação exclusiva do executor descartável, sem entrada de DSN. Usa logins sintéticos individuais por empresa do laboratório IND25, socket local privado, BEGIN READ ONLY, RLS e filtro explícito. Confere papel SQL, modo de transação, tenant, tipo, identificador, versão, estado permitido. Nenhuma informação da linha é devolvida ao cliente; apenas compatibilidade no instante da observação. Erros sem conteúdo bruto. Observação positiva é auditada com o identificador da intenção. Nenhuma capacidade de execução é produzida.

## Limitações

A transação SQLite de identidade é separada da transação PostgreSQL de leitura. O fluxo não resolve commit distribuído, alteração concorrente posterior ou revalidação atômica de escrita. Não realiza transições, não implementa propriedade do registro por usuário, decisão de produção ou integração HTTP. Logins do laboratório ainda possuem privilégios de inserção no escopo B; o adaptador utiliza transação explicitamente somente leitura. A futura arquitetura operacional deverá usar credenciais mínimas próprias e autorização ligada à mesma transação de negócio. A aceitação de uma intenção não substitui verificação completa das condições de domínio.

## Verificação

11 testes locais novos de reconciliação (SQLite/MFA real e leitor simulado) e 24 testes anteriores de contrato/estrutura PASS. O workflow preserva o laboratório B, a suíte C1 e auditoria/privacidade, e acrescenta um laboratório de ponta a ponta com PostgreSQL e identidade real sintética. O laboratório real ainda não foi executado localmente porque o ambiente não possui binários PostgreSQL. O resultado do CI do novo SHA é necessário. IND31-C permanece bloqueada pelo achado histórico pendente de revisão independente, sem exceções.

STAGING_DEPLOYMENT=BLOCKED; PRODUCTION_PROMOTION=BLOCKED.
