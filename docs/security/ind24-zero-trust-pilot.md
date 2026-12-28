# IND24 — Zero Trust e ciclo de vida de empresas

QualityRPA AI V3.0 independente. Modo explícito **zero_trust_pilot**, schema
SQLite 4 novo, chave MFA exclusiva, dados apenas sintéticos e HTTP loopback.
O modo padrão e os schemas 1–3 não são migrados, adotados ou substituídos.
Sem INNA, pagamentos, ERP real, IA externa, clientes ou produção.

## Decisões do servidor

- Cadastro explícito de até 20 identificadores DEMO por operador offline.
  Não há autocadastro pela API, cadastro implícito na criação do usuário,
  nem mudança de empresa de uma identidade existente.
- Empresa ativa é requisito para provisionar, mudar escopo, confirmar MFA,
  recuperar MFA, emitir novas sessões e autorizar cada sessão apresentada.
  A mesma transação SQLite verifica sessão, MFA, empresa, autorização,
  atribuição do módulo e operação sintética. A empresa não vem de campos,
  cabeçalhos nem cookies do cliente; é obtida do token opaco validado.
- Estado ativo, suspenso ou retirado. Suspensão é um corta-acesso por
  empresa: incrementa a geração das identidades, revoga todas as sessões e
  impede recuperação/login/alterações de escopo. Suspensão e retomada
  serializam com operações e invalidação de snapshots de autenticação em
  curso. Retomar exige login novo com MFA. Outra empresa não é desativada.
- Retirada é terminal: desativa contas, revoga sessões, remove fatores,
  códigos de recuperação e grants. Preserva registros sintéticos e
  auditoria; não constitui exclusão de dados pessoais.
- Triggers impedem inserir identidade sem empresa ativa, mover identidade
  para outra empresa, apagar/trocar ID da empresa e reativar empresa retirada.
  FKs compostas dos schemas anteriores ligam os registros aos autores e
  revisores da mesma empresa. Não são uma defesa contra administrador do
  arquivo SQLite ou queries arbitrárias; não equivalem a RLS.
- A trilha registra cadastro e transições e a unidade transacional inclui
  a revogação. Se a trilha falhar, a transição é revertida, não confirmada.
  Para emergência nesse caso, o operador deve parar o processo local.
- A barreira HTTP preserva a allowlist RBAC e bloqueia contexto forjado
  em query, payload, cookies e cabeçalhos conhecidos de identidade/proxy.
  Não há alteração de estado empresarial via HTTP. Seguem bloqueados
  todos os 200 pares método/rota legados e o acesso remoto.
- Perfis, grants explícitos, autoria/revisão separadas e limites anteriores
  permanecem. O piloto não promete disponibilidade contra contenção do
  banco, do limite global de sessões/tentativas ou da capacidade de auditoria.

## Operação futura, somente ambiente local isolado

Configure QUALITYRPA_IDENTITY_MODE=zero_trust_pilot e caminhos absolutos
novos, privados e separados para QUALITYRPA_IDENTITY_PATH e
QUALITYRPA_MFA_KEY_FILE. Não reutilize a chave ou banco dos outros modos.
Em terminal interativo e com acesso local confiável:

1. python scripts/rbac_operator.py create-key
2. python scripts/rbac_operator.py init
3. python scripts/rbac_operator.py register-tenant DEMO-EMPRESA
4. python scripts/rbac_operator.py provision DEMO-EMPRESA DEMO-ANALISTA analista --module estoque
5. python scripts/rbac_operator.py activate DEMO-EMPRESA DEMO-ANALISTA
6. Inicie Uvicorn apenas 127.0.0.1, sem proxy headers; abra /seguranca.
7. Para emergência: python scripts/rbac_operator.py suspend-tenant DEMO-EMPRESA
8. Para retomada: python scripts/rbac_operator.py resume-tenant DEMO-EMPRESA
9. Retirada terminal: python scripts/rbac_operator.py retire-tenant DEMO-EMPRESA
   (exige confirmação interativa do ID; não é apagamento dos registros).

Não execute esses comandos em banco existente nem exponha a rede. O
operador é confiável e deve ser protegido pelo sistema operacional.
ACLS Windows e autenticador físico ainda exigem verificação.

## Aceitação e próximos passos

Testes de cadastro explícito, isolamento de dados sintéticos, empresa suspensa,
retomada, retirada, revalidação da MFA, downgrade de schema, tentativa de
login em voo, falha transacional da trilha, HTTP e loopback real. O CI
executa regressão integral em Windows e Linux e scanners existentes sem
exceções. Resultados são registrados separadamente no GitHub Actions.

Princípios de referência (não certificação):
https://csrc.nist.gov/pubs/sp/800/207/final
https://cheatsheetseries.owasp.org/cheatsheets/Multi_Tenant_Security_Cheat_Sheet.html

IND25: PostgreSQL em instância descartável, papéis de serviço restritos,
políticas RLS, contexto obrigatório e pool/reuso de conexões sem vazamento.
Dados operacionais legados permanecem bloqueados até migração e evidência
de isolamento de cada rota. TLS, WAF, SSO/WebAuthn, KMS, proteção da trilha,
teste autorizado de intrusão e staging ainda não homologados. O alerta
histórico de credencial sintética IND22-A continua sujeito a revisão; não
suprimir scanner ou reescrever histórico. Produção permanece bloqueada.
