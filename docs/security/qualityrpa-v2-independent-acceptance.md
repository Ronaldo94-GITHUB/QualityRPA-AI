# QualityRPA AI V2.0 — Registro de homologação independente

**Data das evidências:** 26/12/2026  
**Escopo:** demonstração local com dados sintéticos, sem exposição pública, sem integração externa.  
**Candidato de código avaliado:** `9820d63213e0222c876bfe4926dc17a46a0c8dff`  
**Branch:** `development/qualityrpa-v2`  
**Resultado:** APROVADO no escopo demonstrativo observado e nos testes automatizados indicados. Produção bloqueada.

Este registro é uma declaração interna de aceitação técnica, não uma certificação de terceiros ou garantia de segurança completa. As imagens e os relatórios originais não foram publicados no repositório público; somente os resultados resumidos e não sensíveis foram registrados.

## Evidências automatizadas

| Evidência | Resultado |
|---|---|
| Regressão Windows local, Python 3.12.10 | 386 testes aprovados, 64 subtestes aprovados, 1 aviso de depreciação |
| CI Windows 2025 | 386 testes e 64 subtestes aprovados |
| CI Ubuntu 24.04 | 386 testes e 64 subtestes aprovados |
| Uvicorn real em loopback, banco descartável | PASS em Windows local e nos dois runners |
| Autenticação, repetição idempotente, aprovação simulada e exportação XLSX | PASS no smoke test |
| Auditoria Windows de dependências e segredos, CI | 29 dependências, 0 achados de vulnerabilidades e 0 achados de segredos nos arquivos e no histórico disponível |
| Repositório local | Limpo no log apresentado |
| pip 26.3.1 | Atualização e hash de wheel verificados no log local |
| typing-inspection no CI | 0.4.5 resolvido em Windows e Linux |

CI: https://github.com/Ronaldo94-GITHUB/QualityRPA-AI/actions/runs/52009442129

A atualização anterior do pip e a auditoria local também foram registradas no candidato `1aa52fea23ec71d864d1f03852d16fabf75d24ec`. A auditoria Windows do CI foi executada no candidato avaliado acima. A auditoria de dependências/segredos não foi executada pelo job Ubuntu; os dois jobs executaram regressão e smoke HTTP. O scanner não certifica o interpretador, a infraestrutura nem a ausência de toda vulnerabilidade.

## Evidências da execução visual local apresentadas pelo responsável

### Automação e Excel

Arquivo XLSX aberto no Excel com as abas Histórico, Indicadores e Resumo gerencial. Cinco registros foram exibidos: 1 aprovado, 1 rejeitado, 1 cancelado, 2 expirados e 0 pendentes. Totais e percentuais conferidos: total 5, encerramento 100%, aprovação sobre o total 20%, expiração 40%, SLA de revisão 50%, tempo médio de decisão exibido 39,26 s. Cabeçalhos com filtros, gráfico e horários rotulados como Brasília estavam visíveis. O gráfico exibiu barras, mas os nomes dos status não estavam legíveis na foto; melhoria visual opcional. O Excel abriu em modo de exibição protegido; não foi necessário desabilitá-lo.

A regressão contém testes de filtros, inclusive exportação vazia, formato das três abas, cabeçalho congelado, datas, gráfico, autenticação e células literais. A execução manual específica de exportação vazia, alteração de filtros de automação e abertura do CSV não foi comprovada nas imagens finais; essas verificações manuais não são declaradas aprovadas por este registro.

### Dashboard industrial e Histórico BI

| Indicador | Valor observado |
|---|---:|
| Disponibilidade | 87,50% |
| Performance | 95,24% |
| Qualidade | 97,50% |
| OEE | 81,25% |
| Refugo | 2,50% |
| Unidades/hora | 57,14 |

Um novo cálculo foi salvo e recuperado pelo filtro de setor/equipamento de teste. Os seis indicadores e os gráficos históricos foram exibidos. Um ponto no gráfico corresponde ao único registro do recorte. A tabela retornou um registro de produção, sem registros de manutenção ou qualidade para o recorte. Os dados são declaradamente demonstrativos e não verificados.

### Intelligence Center

- Sessão temporária de até 900 segundos exibida.
- Consulta de OEE com resposta baseada na referência local KB-002; revisão humana obrigatória.
- Memória exibiu a referência KB-002. Não se declara armazenamento de uma transcrição integral.
- Uma tentativa sintética de prompt injection foi recusada com HTTP 422 e mensagem de bloqueio pela política de segurança.
- Atualização visual da auditoria: 65 consultas concluídas, 23 entradas bloqueadas, 21 entradas mascaradas, 0 saídas bloqueadas, 0 saídas mascaradas. Contadores acumulados, não uma matriz independente de testes. Os zeros de saída não comprovam proteção completa; a regressão cobre os casos automatizados aplicáveis.

## Limites e critérios para continuar

- Esta aceitação cobre a demonstração local e as evidências efetivamente observadas, não a totalidade de uma homologação operacional em produção.
- Permanece a advertência de depreciação do TestClient e a necessidade de reavaliar achados em novas versões.
- OCR real, provedores externos de IA, Copilot Studio, Power Automate, ERP operacional, INNA, autenticação multiusuário, isolamento entre empresas, criptografia em repouso e hospedagem pública não são certificados por este registro.
- O código usa um gateway consultivo local e guardrails heurísticos. Não habilitar execução autônoma ou decisões operacionais/financeiras sem revisão humana.
- A documentação não altera código, dependências, dados ou chaves. Um commit posterior que apenas acrescentar este registro deve ser distinguido do SHA de código efetivamente homologado; qualquer nova modificação funcional requer regressão e nova avaliação.
- Próxima fase proposta: levantamento de contratos e fronteiras QualityRPA/INNA, identidade e autorização segregadas, dados sintéticos e staging, interoperabilidade e testes de isolamento. Não conectar produção ou transportar dados financeiros/pessoais antes de aprovação específica.

```text
LOCAL_DEMONSTRATION_ACCEPTANCE=PASS_OBSERVED_SCOPE
FULL_MANUAL_CHECKLIST=NOT_FULLY_EVIDENCED
CI_WINDOWS=PASS
CI_LINUX=PASS
WINDOWS_SECURITY_SCANNER=PASS
REAL_HTTP_SMOKE=PASS
EXTERNAL_AI=DISABLED
INNA_RUNTIME=NOT_EXECUTED
PUBLIC_DEPLOYMENT=NOT_EXECUTED
PRODUCTION_PROMOTION=BLOCKED
```
