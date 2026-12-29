# IND30-A — reconciliação de evidências e CI do candidato

Escopo: QualityRPA-AI independente; nenhuma hospedagem, credencial real,
migração operacional, integração INNA ou promoção autorizada.

## Matriz de controles (30 iniciais e 10 complementares)

"P" = evidência piloto/implementação parcial; "F" = lacuna operacional.
Nenhuma linha P significa certificação ou cobertura integral do produto.
IDs preservados de independent-v3-security-program.md.

| ID | Controle | Escopo observado / gate restante |
|---|---|---|
| 01 | Autenticação | P: identidade sintética; acesso real pendente |
| 02 | MFA | P: TOTP, recuperação offline (IND22-B); enrolamento real pendente |
| 03 | Passkeys | F: WebAuthn |
| 04 | KDF | P: scrypt; política operacional pendente |
| 05 | Recuperação de senha | P: operador offline; fluxo real pendente |
| 06 | Brute force | P: quotas locais; distribuição pendente |
| 07 | RBAC | P: IND23; módulos operacionais pendentes |
| 08 | ABAC | F: política contextual integral |
| 09 | Menor privilégio | P: piloto default-deny |
| 10 | Sessões | P: expiração, digest e revogação |
| 11 | TLS | F: staging e certificados reais |
| 12 | WAF | F: infraestrutura real |
| 13 | DDoS | F: infraestrutura real |
| 14 | Rate limit | P: identidade e IA locais |
| 15 | SQL injection | P: consultas parametrizadas; auditoria integral pendente |
| 16 | XSS | P: CSP/fixture frontend; DAST pendente |
| 17 | CSRF/SSRF | P: origem/egress restritos no piloto |
| 18 | Autorização por recurso | P: isolamento sintético; APIs de negócio pendentes |
| 19 | Replay/idempotência | P: simulações e MFA de uso único |
| 20 | Rotação de chaves | P: IND26 e IND29-B; custódia externa pendente |
| 21 | Multi-tenant | P: IND24 e IND25; RLS descartável, migração real pendente |
| 22 | Segredos/RLS | P: cofre IND26; integração operacional pendente |
| 23 | Provedores IA/criptografia | P: IND28-A/B; provedor real desabilitado |
| 24 | Aprovação humana | P: simulações; efeitos reais proibidos |
| 25 | Auditoria | P: IND27-A/B; checkpoint externo pendente |
| 26 | Exportação pessoal | P: IND29-A, escopo sintético restrito |
| 27 | Exclusão/histórico | P: IND29-A, exclusão lógica parcial; retenção real pendente |
| 28 | Vulnerabilidades | P: scanner baseline; novo head pendente |
| 29 | CI/CD | P: branch de segurança incluída; resultado integral pendente |
| 30 | Isolamento de ambientes | P: local, staging/produção não provisionados |
| 31 | Prompt injection | P: IND28-B; avaliação adversarial externa pendente |
| 32 | Saída/memória IA | P: IND28-B offline; integração completa pendente |
| 33 | Sandbox/kill switch | F: executores reais bloqueados |
| 34 | Duplo controle | F: aprovação real |
| 35 | SAST | F: cobertura integral |
| 36 | DAST/pentest | F: ambiente autorizado |
| 37 | SBOM/atestação | F: cadeia de artefatos |
| 38 | Secret scanning | P: regra histórica ainda bloqueante |
| 39 | Auditoria resistente a adulteração | P: IND27, HMAC; checkpoint independente pendente |
| 40 | Resposta a incidente/DR | P: IND29-B, backup SQLite criptografado e ensaio; monitoramento/failover/DR PostgreSQL pendentes |

## Decisão de CI

O workflow pré-existente executava apenas pushes em development/qualityrpa-v2
e development/qualityrpa-v3. Nenhum run push/pull_request retornado para o head
anterior 43048c0f4ad1d657a56dd55c4666d09d63aa60c5. A alteração adiciona apenas
a branch de segurança conhecida ao gatilho push e às condições do piloto V3.
Inclui regressão dirigida IND27–30 em Windows/Linux, mantém regressão integral,
RLS descartável, scanner obrigatório Windows, checkout somente leitura,
ações fixadas, nenhum segredo adicional, nenhuma etapa de deploy.
Não usa pull_request_target, não altera V2, não muda os scanners.
O histórico sintético identificado no baseline continua bloqueante: não há
allowlist, supressão ou alteração destrutiva do histórico.

## Gate offline

app/security_release_gate.py exige repositório, ref, evento push, SHA completo
idêntico ao candidato, ID do workflow conhecido, run concluído com sucesso,
conjunto exato de 3 jobs, identidades únicas vinculadas ao run, e passos
obrigatórios concluídos com sucesso (inclui scanner e regressão dirigida).
Divergência, execução ausente, job/step não concluído ou scanner ignorado
resulta BLOCKED. Mesmo um conjunto verde retorna HUMAN_REVIEW_REQUIRED,
com staging e produção BLOCKED. Não é controle de infraestrutura.

O coletor independente deve consultar GitHub para o SHA exato e selecionar
um único run/attempt atual, sem combinar evidência de execuções. Deve fornecer
run_id oficial em cada job, e verificar associação do evento/ref/head;
não preencher campos ausentes por palpite. O módulo não consulta GitHub,
não verifica assinatura dos metadados nem valida origem por si. Entradas
sintéticas testam a política, não atestam um run real. Não há token, rede,
operação de deploy, bypass manual nem autorização comercial.

Comando: python -m pytest tests/test_security_release_gate.py -q

Próximos gates: CI completo no novo head, tratamento revisado da ocorrência
histórica, análise de dependências/SAST/DAST, inventário e SBOM, fronteiras
HTTP reais, staging isolado com TLS, custódia de chaves, recuperação operacional,
revisão independente. IND31 só após evidências; produção segue bloqueada.
