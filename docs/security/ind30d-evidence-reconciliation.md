# IND30-D — reconciliação de inventários e evidências

Candidato independente e sintético. Não há autorização de staging,
produção, integração INNA, alteração de histórico ou operação comercial.

## Execuções observadas

Run 52621828117: dois SBOMs reais do mesmo head com 31 componentes
Linux e 32 Windows. Os 31 componentes comuns tinham versões idênticas;
colorama 0.4.6 era adicional no Windows. Os 75 caminhos Python analisados
coincidiam; os hashes brutos eram distintos entre plataformas. Conversão
de fim de linha é uma explicação plausível, mas não demonstrada pelos
relatórios antigos. Run 52623773655: regressão integral Linux 876 testes
e 1098 subtestes aprovados, 1 aviso, PostgreSQL RLS PASS; scanner
Windows seguia pendente durante a preparação desta revisão.

A versão typing-inspection 0.4.5 observada nos dois SBOMs do run
52621828117 e novamente no Linux do run 52623773655 passa a ser
restrição exata no candidato. Não é lockfile com hashes nem auditoria
de vulnerabilidades; o CI precisa instanciar e verificar.

## Evidência e gate

- scripts/ci_supply_chain.py preserva hash bruto SHA-256 e também
  registra hash do texto Python decodificado (UTF-8 com BOM aceito,
  CRLF/CR normalizados para LF). O relatório inclui o SHA completo do
  HEAD. A comparação de hashes normalizados não atesta igualdade
  binária; hashes brutos continuam visíveis.
- scripts/local_security_audit.py conserva todas as verificações
  anteriores e emite SCANNER_EVIDENCE_JSON compacto: SHA do HEAD,
  SHA-256 do mapa nome/versão normalizado do inventário instalado,
  estado de árvore inalterada, status/quantidade de achados para
  dependências, arquivos rastreados e histórico, contagens de cobertura.
  Não contém valores de segredos, textos de achados ou credenciais.
  Não suprime ocorrências; achado em histórico continua bloqueante.
- app/security_evidence.py valida estrutura do SBOM e grafo (referências
  existentes, nomes/versões, head, duplicação, cobertura de nós).
  Compara versões e conjunto de pacotes entre plataformas, aceitando
  exclusivamente a distinção observada: colorama somente no Windows.
  Nova divergência é bloqueada para revisão. Não é validação integral
  do esquema CycloneDX nem uma política universal de dependências.
- Compara escopo, caminhos e hashes normalizados de fontes entre os
  dois relatórios estáticos, exige status PASS sem achados e vincula
  o scanner Windows ao mesmo inventário. Falta de relatório, scanner
  incompleto, contagem incorreta, achado ou mudança de código bloqueia.
- review_candidate combina a validação IND30-A dos jobs/steps CI com
  a reconciliação dos conteúdos. Mesmo 100% verde retorna
  HUMAN_REVIEW_REQUIRED, staging e produção permanecem BLOCKED.

## Limitações

O coletor independente ainda deve consultar GitHub para o mesmo SHA,
evento, run e tentativa; não combinar logs de execuções distintas,
nem preencher campos ausentes. O código não autentica a fonte, não
verifica assinatura ou atestação, não executa scanner próprio nem
implanta serviço. O formato compacto não substitui relatório integral
de achados e revisão técnica. A reconciliação antiga não pode ser
retroativamente marcada verde (relatórios sem novos campos).
A matriz de testes usa fixtures sintéticas. Revisão humana independente,
scanner histórico, avaliação SAST/DAST abrangente e staging seguro
continuam gates obrigatórios.
