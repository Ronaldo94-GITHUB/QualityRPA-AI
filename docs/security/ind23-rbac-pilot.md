# IND23 — Controles de acesso por perfil e módulo

QualityRPA AI V3.0 independente — ambiente de desenvolvimento local sintético.
Não habilita clientes, operações financeiras/industriais, sistemas ERP, IA
externa, INNA, migrações de dados existentes ou produção.

## A arquitetura do piloto

O modo explícito `rbac_pilot` exige autenticação MFA TOTP. Usa o schema de
identidade 3 e um banco SQLite novo, separado do piloto MFA anterior e dos
bancos operacionais. Uma chave mestre exclusiva fica fora do repositório
e do banco. Modos antigos não aceitam o novo schema, e vice-versa.

O catálogo de 28 módulos é compartilhado com a central existente. O
inventário estático de 200 pares método/rota legados tem classificação
explícita por módulo e teste de completude. **Essas rotas legadas continuam
bloqueadas**, inclusive para administradores com token válido. O piloto
inclui seis novas rotas autenticadas que trabalham exclusivamente com
metadados e registros sintéticos, não com tabelas reais. Os testes comparam
a matriz com o inventário e exercitam a barreira de todas as rotas legadas.

A autorização ocorre a cada operação, dentro da mesma transação que consulta
o principal, a atribuição de módulo e o estado do registro. A empresa e o
usuário derivam da sessão, nunca de parâmetros enviados pelo cliente. A
interface exibe apenas módulos atribuídos, mas decisões do servidor não
dependem da interface. Nenhum perfil recebe módulos por padrão; não existe
curinga, hierarquia que concede todos os módulos ou concessão HTTP.

## Política inicial de seis perfis

| Perfil | Permissões no módulo atribuído |
| --- | --- |
| Administrador | Leitura e auditoria; gestão do diretório de identidades da própria empresa. Não cria, envia ou revisa registros |
| Gestor | Leitura e revisão sintética por pessoa diferente do autor |
| Analista | Leitura, criação e envio sintético para revisão |
| Operador | Leitura e criação/envio sintético apenas nos módulos operacionais selecionados |
| Auditor | Leitura e auditoria do módulo; sem alteração ou aprovação |
| Leitor | Somente leitura |

Restrições adicionais: ERP, Automation Center, Intelligence Center, agentes,
orquestrador, conhecimento e documentos permanecem somente leitura para todos
os perfis; auditoria pode ser consultada por auditor/administrador atribuído.
Não há regras de operação real ou aprovação financeira. Toda revisão indica
`validado_demo` ou `rejeitado_demo`, sem executar ações externas.

## Escopo, trilha e segregação

A atribuição por empresa, usuário e módulo é persistida. Operador local
confiável pode substituir perfil e escopo de uma conta ativa, revogando todas
as sessões na mesma transação. O novo login exige MFA. Concessões vazias
negam todo acesso a módulos; o operador precisa selecionar explicitamente
cada módulo. Não é permitido alterar perfil/empresa por payload HTTP.

Cada registro sintético tem ID aleatório gerado pelo servidor, módulo,
empresa, autor, estado e revisor; não aceita texto livre, arquivos, valor
financeiro, documentos, identificadores reais ou comando. Consultas e
alterações incluem o tenant e o módulo da sessão/atribuição. Somente o autor
envia rascunho; revisão exige estado enviado e revisor diferente do autor,
inclusive após troca de perfil. Revisão concorrente tem no máximo um
vencedor. Auditoria permite/nega operação, registra ID sintético em mutações
autorizadas e reverte alterações se não puder registrar o evento. Diretório
de auditoria de identidade não expõe eventos de módulos sem atribuição.
Limites: 500 registros por empresa, 2.000 no piloto, 100 por consulta;
retenção de auditoria e limites de identidade herdados do IND22. Não há
paginação ou limpeza operacional automática neste piloto.

O limite global de registros e auditoria é um controle de capacidade local,
não uma arquitetura de disponibilidade de produção. A trilha SQLite não
é imutável perante um administrador da máquina; controles de backup,
monitoramento e privacidade permanecem pendentes.

## Uso futuro (não é necessário executar agora)

Em uma pasta privada fora do repositório configure:
- `QUALITYRPA_IDENTITY_MODE=rbac_pilot`
- `QUALITYRPA_IDENTITY_PATH`: banco novo, nunca um banco anterior
- `QUALITYRPA_MFA_KEY_FILE`: caminho absoluto da chave exclusiva

No terminal local interativo:

1. `python scripts/rbac_operator.py create-key`
2. `python scripts/rbac_operator.py init`
3. `python scripts/rbac_operator.py provision DEMO-EMPRESA DEMO-ANALISTA analista --module estoque --module compras`
4. `python scripts/rbac_operator.py activate DEMO-EMPRESA DEMO-ANALISTA`
5. Abra /seguranca com Uvicorn exclusivamente em 127.0.0.1 e sem proxy headers.
6. Para substituir escopo/role: `python scripts/rbac_operator.py scope DEMO-EMPRESA DEMO-ANALISTA leitor --module estoque`.
   Todas as sessões anteriores são revogadas; ausência de --module remove
   todas as atribuições. Para perda de autenticador, use recover com a senha
   e um código de recuperação, depois activate. Para desativação, use disable.

O operador offline é confiável e deve receber proteção de sistema
operacional. KMS, ACL Windows verificada, autenticação de operador remoto,
segregação administrativa real e regras de aprovação comercial estão fora
do piloto. Não publique este ambiente local.

## Critérios de aceitação

Testes de inventário, matriz de seis perfis x 28 módulos, grants vazios,
violação horizontal/vertical, alteração de payload, separação autor/revisor,
revogação, concorrência, falha de auditoria, limites, schema e MFA; HTTP
loopback real e regressão do aplicativo. Todos os testes usam dados
descartáveis. Testes visuais em navegador e em autenticador físico pendentes.

Próximas etapas: IND24 isolamento dos dados operacionais com contexto
obrigatório e negação cruzada; IND25 PostgreSQL/RLS; revisão de políticas por
empresa e fluxo real de aprovação. Este piloto não é uma homologação de
segurança multi-tenant dos bancos antigos ou um certificado de conformidade.
O alerta histórico sintético IND22-A continua sujeito à revisão, sem
exceções de scanner e sem reescrever o histórico.

Referência: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
