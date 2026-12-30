# IND32-A — contrato de piloto de qualidade (design local, sem execução)

Base: ec8cdd73877a91cd8c07e6971b49075f19bf3517. Branch de design separada para não cancelar o CI da IND31-B-R1. Não há merge, runtime, staging, produção, integração externa nem dados reais autorizados. IND31-C continua pendente de avaliação independente.

## Escopo e invariantes

| Módulo | Rotas legadas classificadas |
|---|---:|
| Não conformidades / CAPA | 11 |
| Auditorias de qualidade / SGQ | 11 |

Total: 22 rotas (12 GET e 10 POST), 29 operações (17 de escrita, 9 de revisão humana). Rotas mistas discriminam explicitamente o comando; nenhuma ação desconhecida ou rota nova é presumida autorizada.

O contrato app/quality_pilot_contract.py é inventário executável. Deriva compatibilidade de papéis das regras já existentes em app/rbac_policy.py e não cria novas concessões: gestor revisa; analista cria/envia; operador cria/envia NC onde já previsto pelo RBAC; administrador, auditor e leitor não recebem escrita de negócio. Todo papel ainda precisa de concessão explícita, sessão MFA válida e autorização no servidor. A matriz não é autorização, não aceita credenciais, não executa transições e não se conecta ao banco.

Escrita exige identidade/tenant derivados no servidor, chave de idempotência, controle de versão, auditoria atômica e ausência de efeito externo. Revisão requer decisão humana e separação de responsabilidades. O desenho exige vínculo de NC e documentos ao mesmo tenant, com referência a documento vigente se fornecida, verificador diferente do aprovador do plano, métricas PPM por comparação inteira, amostra suficiente e checklist completo.

## Próxima implementação condicionada

1. Revisar IND31-C e reconciliar o CI; não suprimir alerta histórico.
2. Projetar esquema descartável específico para NC/SGQ com chaves compostas tenant/registro, FK cross-tenant proibida, RLS forçada e operação por login restrito. Não usar tabelas SQLite legadas para autorização.
3. Derivar ator de sessão autenticada; verificar concessão e ciclo de vida por transação, vincular versões e operações de idempotência a tenant/ator/registro, validar decisão e persistir evento na mesma transação. Proibir autoaprovação.
4. Testar dados sintéticos com duas empresas, papéis independentes, colisão de identificadores, concorrência, revogação, replay e rollback. Definir retenção, exportação, backup e recuperação.
5. Somente após evidências independentes, revisão humana e autorização específica, avaliar staging de rotas novas. Rotas legadas permanecem bloqueadas nos modos de identidade.

## Testes locais

16 testes específicos de design, incluindo matriz de 29 operações x 6 papéis (174 subcasos); 24 testes de contrato comercial e 21 de fronteira IND30C aprovados. Total 61 testes unittest; ambiente local distinto do CI. Hash do contrato: 392daa949801b4a88e0c87c375cde45467e646a3a5bb34b4e785e617c60ad9ce. Estes resultados não são evidência de isolamento real, homologação de módulo nem aceite comercial. A branch de design não dispara o CI existente. Produção e staging BLOCKED.
