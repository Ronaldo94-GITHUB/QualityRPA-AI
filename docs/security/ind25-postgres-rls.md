# IND25 — PostgreSQL: isolamento RLS em cluster descartável

QualityRPA AI V3.0 independente. Somente dados sintéticos. Esta etapa
não conecta o PostgreSQL ao servidor FastAPI, não migra SQLite existente,
não cria clientes, não acessa INNA, ERP, Neon, staging ou produção.
Nenhum serviço pago é provisionado. O CI usa os binários PostgreSQL
pré-instalados no runner Ubuntu e inicia um cluster novo, exclusivamente
em socket Unix privado, sem portas TCP e com autenticação SCRAM-SHA-256.
Não usa DATABASE_URL do ambiente nem conexões externas.

## Arquitetura

- `qrp_owner`: papel sem LOGIN, responsável pelos objetos; não é
  concedido ao runtime.
- `qrp_runtime`: papel de grupo sem LOGIN, sem superusuário,
  BYPASSRLS, criação de bancos/papéis ou replicação.
- Uma credencial PostgreSQL distinta por empresa piloto, mapeada em
  `qrp_private.tenant_registry`, que o runtime não pode ler/modificar.
  O login de teste sem mapeamento não tem acesso a registros.
- O contexto de cada transação usa `SET LOCAL qualityrpa.tenant`.
  A função de política compara o contexto com o **SESSION_USER**
  autenticado e a empresa ativa na tabela privada. Não confia
  isoladamente em GUC/claim controlável pelo cliente.
- A função SECURITY DEFINER tem search_path fixo, referências de tabela
  qualificadas e EXECUTE revogado de PUBLIC. O grupo de runtime recebe
  apenas EXECUTE e USAGE necessários; a tabela de mapeamento permanece
  privada. O papel dono não tem política de acesso aos dados.
- RLS ENABLE + FORCE em ambas as tabelas sintéticas, política USING
  para leitura/alteração e WITH CHECK para novos valores. Chaves
  primárias e FK incluem empresa, módulo e registro. IDs iguais
  podem existir em empresas diferentes; vínculos cruzados são negados.
- Escrita limitada a metadados de três módulos: estoque, PCP e não
  conformidades. Eventos são append-only perante o papel de runtime.
  Não há texto livre, arquivos, valores reais ou autorização
  operacional. DELETE, TRUNCATE, DDL e alteração de tenant são negados.

Exemplo do contrato para uma futura aplicação, **após** autenticar o
usuário, conferir MFA, estado empresarial e grant do módulo no servidor:

```sql
BEGIN;
SET LOCAL qualityrpa.tenant = 'DEMO-A';
SELECT tenant_id, module, record_id FROM qrp_pilot.records;
COMMIT;
```

A futura implementação deve parametrizar o contexto pelo driver
(`set_config('qualityrpa.tenant', parâmetro, true)`), nunca concatenar
entrada HTTP. O pool deve ser separado por credencial/empresa, sem
reutilizar login de A para B. Reutilização de uma conexão da mesma empresa
exige transação nova, rollback em erro e reset/validação no checkout.
O teste real executa várias transações na mesma conexão psql, com commit,
rollback, tentativa de contexto errado e DISCARD ALL. Não é um teste de
um pool de produção nem integração de aplicação.

## CI e operação de teste

`python3 scripts/ci_postgres_rls.py` em Linux não-root com binários
PostgreSQL >=16 presentes em /usr/lib/postgresql. O script cria só um
diretório temporário privado, cluster e banco qualityrpa_ind25 novos,
gera senhas distintas em memória, executa a migração protegida por
marcador explícito e testes usando autenticação real por cada login.
Para o bootstrap usa um arquivo 0600 removido após initdb.
A senha de cada conexão é passada ao subprocesso por ambiente restrito,
nunca na linha de comando ou nos logs. O script não propaga variáveis
PG* ou credenciais de deployment e não imprime saída SQL sensível.
Ao final, para o processo e remove o diretório temporário; não modifica
serviços PostgreSQL do host. Falha de requisito ou de teste bloqueia a
própria execução; nenhuma simulação substitui o PostgreSQL real.

Casos incluem autenticador SCRAM, senha errada, flags de papéis,
RLS forçada inclusive para owner, contexto ausente/vazio/falso,
principal não mapeado, leitura sem filtro, mesma chave em empresas
diferentes, INSERT/UPDATE/DELETE/DDL/TRUNCATE proibidos ou filtrados,
FK composta, alteração de registry/role/sessão proibida, ausência de
vazamento de contexto em commit/rollback, suspensão e retomada.
Evidências: job IND25 disposable PostgreSQL RLS no GitHub Actions.

## Limites e gates

O papel dono e o bootstrap são de confiança: superusuário/administrador
do host pode contornar controles. RLS não substitui autenticação,
parametrização, RBAC por usuário/módulo nem autorização de estados de
workflow. A tabela de associação PostgreSQL ainda não está sincronizada
com o ciclo de vida SQLite do IND24. A suspensão testada usa novas
transações após o commit da mudança de estado; uma transação longa
com snapshot antigo precisa ser explicitamente terminada em produção.
Não há TLS de rede, pool real, secret manager, rotação de credenciais,
backups criptografados, integração com FastAPI ou migração dos 200
pares método/rota legados. O piloto HTTP continua SQLite separado e
os endpoints operacionais continuam fechados em modo de identidade.
Nenhuma alegação de conformidade LGPD ou de prontidão comercial.

Próximos gates: credenciais/segredos e criptografia (IND26), adaptador
transacional e integração de autorização com PostgreSQL, migração
progressiva e testes por endpoint, privacidade, auditoria e staging.
Não suprimir o scanner histórico IND22-A. Produção permanece bloqueada.

Referências:
- https://www.postgresql.org/docs/16/ddl-rowsecurity.html
- https://www.postgresql.org/docs/16/sql-createpolicy.html
- https://www.postgresql.org/docs/16/sql-set.html
- https://www.postgresql.org/docs/16/functions-info.html
