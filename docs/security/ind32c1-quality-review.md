# IND32-C1 — identidade e revisão de qualidade em laboratório sintético

Base 6a45753a56615b66360433ea8328469b24e54fe5 (IND32-B). Branch de design separada. Sem merge, staging, produção, dados reais, API nova ou integração INNA.

## Escopo implementado

- Novo esquema SQLite descartável 11, domínio criptográfico separado, inicialização explícita. Reutiliza identidade sintética, senha scrypt, MFA TOTP, ciclo de vida Zero Trust, RBAC por módulo e cadeia de auditoria autenticada da plataforma. Não migra esquemas anteriores.
- Consulta de compatibilidade cobre as operações classificadas de IND32-A, com principal derivado da sessão e concessão explícita. Não retorna uma capacidade de execução.
- Nove operações de revisão de NC e SGQ mapeadas para códigos fechados. Analista ou operador elegível solicita; gestor distinto, no mesmo tenant e com concessão do módulo, pode aceitar ou rejeitar a intenção. Verifica geração/estado/permissão atual do solicitante, sessão e tenant ativos, expiração de 600 segundos e confirmação explícita. O revisor deve apresentar TOTP novo, consumido na mesma transação da decisão; cinco falhas em cinco minutos limitam tentativas.
- Estados das intenções reconstituídos a partir da cadeia assinada, com checkpoint independente, detecção de adulteração e rollback de decisão/fator se a gravação da auditoria falhar. Intenção repetida da mesma empresa, operação, registro e versão é rejeitada conservadoramente, inclusive após expiração. Não se trata de replay com resposta idempotente.

## Limites

É um piloto de intenções: alvo e versão são apenas identificadores sintéticos e não são verificados no PostgreSQL. A aceitação não é autorização de execução nem prova de ação humana física; é uma decisão explicitamente confirmada com nova autenticação por fator. Não há leitura/escrita de registros PG, transações entre bancos, autorização por proprietário de NC, aplicação de transições, vínculo com estado atual do registro ou capacidade reutilizável. O checkpoint deve ser mantido independentemente como nas fases anteriores. Nenhum código de negócio legado foi exposto. A próxima etapa C2 deverá estabelecer vínculo confiável do principal com armazenamento e versão, sem confiar em claims de cliente e sem transformar a aceitação isolada em token de execução.

## Evidências

IND32-B: 24 testes e 45 casos reais PostgreSQL aprovados no run 52665752188. IND32-C1: 21 testes locais de identidade/revisão, 16 testes de contrato e 8 testes estruturais e 39 testes anteriores de auditoria e privacidade aprovados (84 no conjunto local); CI específico deverá revalidar a identidade, auditoria, privacidade e armazenamento do novo SHA.

IND31-B-R1: run 52664497962, regressões Windows e Linux 935 testes e 1961 subtestes aprovados em cada plataforma, PostgreSQL RLS aprovado, auditoria Windows das 32 dependências e snapshot sem achados. O job Windows e o gate geral continuam bloqueados pelo único achado histórico em revisão independente. Não há exceção automática nem certificação comercial.

STAGING_DEPLOYMENT=BLOCKED; PRODUCTION_PROMOTION=BLOCKED.
