# IND29-A — controles de privacidade do piloto sintético

Candidato local/offline do QualityRPA AI V3, schema SQLite 9 exclusivo,
domínio HMAC distinto e nova tabela de preferências opcionais. Não há
migração, endpoint HTTP, tratamento de dados pessoais reais, integração
INNA, provedor externo, produção ou declaração de conformidade jurídica.

## Consentimento e minimização

- Aviso versionado 1 para finalidade `preferencias_opcionais`, com
  somente idioma e layout enumerados. Default deny, opt-in explícito
  booleano, nenhuma caixa pré-marcada, nenhum conteúdo livre.
- O aceite deste piloto é específico a essas preferências, não uma
  autorização genérica para IA, marketing, transferência de dados ou
  outros tratamentos. A revogação apaga a preferência e impede nova
  gravação até novo aceite.
- Consentimento e estado são derivados da auditoria autenticada.
  A linha opcional possui HMAC com tenant, usuário, valores,
  horário, expiração e sequência do evento correspondente.
  Alteração, remoção não registrada ou restauração de linha anterior
  são recusadas. A chave e o checkpoint externo continuam gates.

## Acesso, exportação e exclusão

- Proprietário e tenant são derivados da sessão MFA, não aceitos
  como parâmetro. Usuários não podem exportar/excluir preferências
  alheias, inclusive em tenants distintos com o mesmo identificador.
- Exportação JSON-compatible seleciona identidade sintética,
  concessões, consentimento, preferências, registros de autoria
  própria e contagens de auditoria por categoria. Exclui verificadores,
  salt, fator MFA, códigos de recuperação, tokens, digests, identidade
  de terceiros, conteúdo bruto e IDs de registros em eventos de auditoria.
  A exportação não é uma cópia integral de todos os dados do produto.
- Exclusão lógica da preferência, com SQLite secure_delete habilitado
  no caminho da exclusão, e evento atômico. Prazo piloto de 30 dias
  desde a gravação; leitura/exportação remove preferências vencidas,
  e operador local confiável pode fazer expurgo em lote, recebendo
  somente o total. Sem scheduler: a execução periódica permanece
  pendente. Retenção de auditoria, backups e dados operacionais
  exige política própria.
- Encerramento da própria conta exige confirmação expressa, verificação
  novamente de senha e TOTP não consumido, com quotas existentes e
  revalidação da sessão. Remove preferências, sessões, códigos,
  fator MFA e grants; substitui o verificador e o salt vivos;
  desabilita a identidade. Preserva identidade sintética, registros
  vinculados e cadeia de auditoria. Não equivale a exclusão total.
- Desabilitação offline e retirada terminal do tenant também expurgam
  preferências. Suspensão bloqueia as operações do titular neste
  piloto; fluxo alternativo de atendimento ao titular suspenso
  é gate futuro. Todas as mudanças e auditoria compartilham transação.
  Falha de auditoria aborta a operação e impede entregar exportação.

## Validação

`python -m unittest discover -s tests -p test_privacy_controls.py -v`
ou `python -m pytest tests/test_privacy_controls.py -q`.

Fixtures descartáveis, chaves geradas no processo, identidades sintéticas,
MFA/RBAC/SQLite reais do piloto. Cobrem consentimento, minimização,
exportação, segregação, expiração, revogação, integridade HMAC, encerramento,
reauth, rollback e isolamento de schemas.

## Limites e gates

Não há garantia de eliminação física em SSD, páginas antigas, memória,
journals, snapshots, backups ou sistemas externos. Não há garantia
jurídica de consentimento válido nem atendimento completo de direitos.
A cadeia auditável mantém pseudônimos sintéticos e não é expurgada
automaticamente; ambiente real requer classificação, bases/finalidades,
retenção aprovada, fluxo para titulares sem sessão, análise de
obrigação de guarda, tratamento de exceções, autenticação reforçada,
gestão de solicitações e revisão jurídica/segurança. A política de
30 dias não é prazo legal; foi escolhida só para o piloto. A exportação
não cobre logs de infraestrutura, provedores ou módulos operacionais.
Os dados opcionais fixos não são criptografados: o HMAC protege
integridade, não confidencialidade. Chaves/checkpoints externos,
monitoramento, restauração de backups, CI com versões fixadas e
homologação integral seguem pendentes. Produção permanece bloqueada.
