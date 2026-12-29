# IND27-B — auditoria transacional de identidades e permissões

Candidato local e offline do QualityRPA AI V3. Estende o cofre sintético
IND26 e reutiliza o formato de checkpoint da IND27-A, com domínio HMAC
distinto. Nenhum banco existente é convertido ou aberto pela API HTTP.
Nenhuma integração externa, INNA ou implantação é autorizada.

## Arquitetura

Novo schema SQLite 6, inicializado exclusivamente em arquivo novo com
`initialize_audited_vault`. Os schemas 1–5 permanecem inalterados.
O `AuditedVaultStore` herda MFA, RBAC, Zero Trust e cofre sintético.
O registro original `identity_audit` e sua cadeia `audit_chain_tags`
são escritos **na mesma conexão e transação** da operação auditada.
Toda operação pelo novo store verifica a cadeia antes do acesso e
antes de confirmar a transação. Falha de integridade ou de gravação
aborta as respectivas mutações, inclusive sessão/TOTP, alteração de
tenant, registro sintético e credencial do cofre. A reserva de quota
do login continua acontecendo em sua transação anterior, de propósito.

## Escopo e autorização

- Eventos fixos dos fluxos existentes (MFA, login, logout/revogação,
  tenant, RBAC e cofre) e identificadores sintéticos validados.
- HMAC-SHA256 com instância, sequência, horário, tenant, ator, evento e
  vínculo anterior; chave dedicada diferente da chave MFA e de cada
  chave do cofre. Nenhuma senha, TOTP, token, segredo ou texto livre.
- Consulta segue as permissões originais: administrador do tenant
  vê seus eventos de identidade; eventos de módulo só são visíveis por
  concessão explícita e papel auditor/administrador. O evento de
  login desconhecido não atribui uma identidade não verificada.
- Checkpoint exato exigido; handle desatualizado não opera, nem
  automaticamente adota uma cadeia futura. O checkpoint em memória
  muda somente após commit bem-sucedido. Operador confiável é responsável
  por recuperar e custodiar o último checkpoint fora do banco.
- Limite de 10.000 eventos sem descarte, para não quebrar a cadeia.
  A consulta herdada continua limitada aos últimos 30 dias/100 eventos;
  o armazenamento não aplica expurgo automático nesta demonstração.

## Validação

`python -m unittest discover -s tests -p test_identity_audit_chain.py -v`
ou `python -m pytest tests/test_identity_audit_chain.py -q`.

Fixtures descartáveis geram chaves em memória; MFA, roles, isolamento,
cofre e SQLite são executados localmente. Testes verificam adulteração,
checkpoint obsoleto, concorrência, schema, segregação de chave, ausência
de identificadores não verificados, rollback de mutações e preservação
das permissões.

## Gates pendentes

Não há novo endpoint, modo HTTP, migração de clientes, WORM, assinatura
digital, atestação temporal, armazenamento externo de checkpoints ou
custódia/rotação da chave de auditoria. A integridade do banco de auditoria
não prova integridade de todos os dados operacionais. Eventos fora dos
hooks existentes (por exemplo autenticação malformada, rejeições anteriores
à transação e algumas negativas de sessão) não são integralmente registrados.
Ainda faltam cobertura de eventos, durabilidade/recuperação do checkpoint,
observabilidade, retenção segura, desempenho, teste em CI Windows/Linux,
revisão de segurança externa e homologação. A aplicação permanece bloqueada
para dados reais e produção. A chave e o checkpoint devem ter proteção
independente; sem checkpoint atual não há garantia contra rollback.
