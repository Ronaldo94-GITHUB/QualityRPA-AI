# IND22-B — MFA TOTP e recuperação offline

Escopo: QualityRPA AI V3.0 independente, exclusivamente ambiente local com
identidades DEMO, banco descartável e nenhuma operação real. Nenhum serviço
externo ou dependência adicional é necessário.

## Decisões e controles

- Modo explícito `mfa_pilot`: mesmas seis rotas de identidade do piloto anterior;
  todas as rotas dos módulos, API legada, tráfego não loopback e tentativas de
  usar chave compartilhada permanecem bloqueadas. O modo anterior não aceita
  o banco MFA; o novo modo não aceita o banco v1. Não há migração implícita,
  reescrita do banco existente ou fallback para código de recuperação.
- TOTP compatível com RFC 6238 (HMAC-SHA1, seis dígitos, 30 segundos).
  O passo atual e um passo adjacente para cada lado são tolerados. A ativação
  consome o passo e exige a senha. O login exige ativação prévia e os dois
  fatores. O último passo aceito é persistido e atualizado atomicamente junto
  com a sessão: repetições, passos antigos e concorrência são rejeitados.
- A senha permanece protegida por scrypt. A semente TOTP de cada identidade
  deriva de uma chave mestre aleatória de 32 bytes, do identificador da empresa,
  do usuário e de um salt individual usando HMAC-SHA256 com separação de domínio.
  Não é uma criptografia de todo o banco: a semente e a chave mestre não são
  armazenadas no SQLite. O arquivo da chave fica fora do repositório, deve ser
  exclusivo deste ambiente e ser protegido por ACL/permissions e por backup
  controlado. POSIX rejeita permissões de grupo/outros; Windows necessita ACL
  verificada pelo operador antes de uso. Chave ausente, diferente, arquivo
  inválido ou colisão com banco bloqueia o acesso. Comprometimento da chave
  pode comprometer todos os fatores deste ambiente; KMS, rotação controlada
  de chave mestre e recuperação de desastre permanecem pendentes.
- Recuperação somente mediante operador local, senha e código aleatório de
  recuperação de 128 bits; os códigos são armazenados por digest e não servem
  para login HTTP. A recuperação consome o código, revoga todas as sessões,
  invalida todos os códigos antigos, troca salt/semente e exige nova ativação.
  Não há emissão de sessão na recuperação. Não há reset administrativo
  baseado apenas em senha, recuperação por e-mail ou bypass de MFA. Perda
  simultânea de senha e recuperação exige fluxo futuro de verificação humana.
- Os limites persistentes de tentativas são compartilhados por login,
  ativação e recuperação. Auditoria não grava senha, código, semente,
  chave mestre ou bearer. Os segredos apresentados pelo CLI são exclusivos
  dos testes sintéticos e devem ser transmitidos por canal privado, nunca
  gravados em logs, repositórios, capturas de tela ou histórico de comandos.

## Uso futuro no piloto (não há necessidade de executar agora)

Crie um diretório privado **fora** do Git. Configure
`QUALITYRPA_IDENTITY_MODE=mfa_pilot`,
`QUALITYRPA_IDENTITY_PATH` com um novo banco e
`QUALITYRPA_MFA_KEY_FILE` com um arquivo absoluto separado.
Não reutilize o banco de identidade anterior ou o arquivo de outro módulo.

1. Execute `python scripts/mfa_operator.py create-key` e `init`.
2. Provisione uma conta sintética: `python scripts/mfa_operator.py provision DEMO-EMPRESA DEMO-USUARIO administrador`.
   Senha digitada de forma interativa; transfira a semente manualmente para
   um autenticador em dispositivo separado; guarde os códigos de recuperação
   em outro local protegido.
3. Execute `python scripts/mfa_operator.py activate DEMO-EMPRESA DEMO-USUARIO`,
   informe senha e TOTP; aguarde o próximo código antes de entrar.
4. Inicie Uvicorn somente em 127.0.0.1 com `--no-proxy-headers`, abra /seguranca.
   Não exponha na rede nem implante em serviço de nuvem.
5. Se perder o autenticador, operador usa `recover DEMO-EMPRESA DEMO-USUARIO`
   com senha e código de recuperação; repete a ativação. O CLI não aceita
   redirecionamento de entrada/saída nas ações que exibem ou recebem segredos.

## Aceitação e limites

Testes: vetores RFC, confirmação de cadastro, senha+TOTP, anti-replay durável,
concorrência, limite de tentativas, isolamento da identidade, recuperação,
desativação, chave incorreta, matriz de modos, ausência de credenciais no banco,
HTTP, regressão e Uvicorn real. O scanner histórico ainda requer revisão do
alerta sintético IND22-A; não há exceção, reescrita do histórico ou dispensa.

TOTP não é resistente a phishing. Testes automatizados não comprovam que um
usuário real protegeu o segundo fator em dispositivo independente; revisão
visual e teste em autenticador físico seguem pendentes. Passkeys/WebAuthn,
segurança de dados operacionais, RLS, criptografia completa, serviços
hospedados e homologação de produção seguem bloqueados. Nenhuma alegação
de certificação OWASP/NIST ou conformidade regulatória.

Referências: https://www.rfc-editor.org/rfc/rfc6238 e
https://cheatsheetseries.owasp.org/cheatsheets/Multifactor_Authentication_Cheat_Sheet.html
