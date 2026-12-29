# IND30-B — inventário Python, política estática e correção de CI

QualityRPA-AI independente, candidato sintético; nenhum merge, deploy,
credencial real, instalação de ferramentas adicionais ou operação externa.

## Diagnóstico da execução 52620756154 (head 5c19703)

- PostgreSQL RLS descartável: PASS.
- Linux: 832 testes e 1031 subtestes passaram, 1 warning; regressão integral.
- Windows: etapa IND27–30 falhou com 8 falhas no teardown de
  test_audit_integrity.py, 143 testes e 136 subtestes passaram.
  WinError 32 nas remoções de SQLite temporário. O context manager
  sqlite3.Connection realiza commit/rollback mas não fecha a conexão.
  Corrigido com contextlib.closing combinado com a transação e novo teste
  de commit + fechamento. Não há supressão, skip ou alteração das asserções
  de adulteração, integridade e rollback. Revalidação Windows pendente.
- O scanner Windows não chegou a executar; detectada em revisão estática
  uma lista fixa que não aceitava a branch candidata. Incluída somente
  security/qualityrpa-ind27a-audit-integrity, mantendo todos os demais
  pré-requisitos e regras. A ocorrência histórica sintética documentada
  segue bloqueante: nenhuma allowlist, exclusão, reescrita ou supressão.

## Evidência adicional obrigatória em Windows/Linux

scripts/ci_supply_chain.py roda antes da regressão, apenas na branch
candidata. O gate IND30-A exige sucesso desta etapa em ambos os jobs.

- Inventário de todas as distribuições Python no venv do projeto, sem
  instalar ferramentas novas. Confere dependências diretas com versões
  exatas de requirements.txt, nomes normalizados, duplicidade, versões e
  arestas ativas de dependências base. Rejeita origem direta/VCS e
  inconsistências. Emite documento JSON no formato básico CycloneDX 1.6,
  com componentes, versões, purls e relações, associado ao SHA completo.
  Sem licenças/hashes de binários/assinaturas; sem validação externa de
  esquema. Extras opcionais não são resolvidos pelo grafo, embora todos
  os pacotes instalados estejam no inventário. Não inclui OS, Node, OT,
  imagens, serviços, cadeia de build ou dependências não instaladas.
  O arquivo constraints.txt ainda contém um limite mínimo, não um lock
  integral. Não confundir inventário com análise de CVEs.
- Política AST dirigida a chamadas explícitas de avaliação/execução
  dinâmica, desserialização insegura, shell e desativação literal de TLS.
  Escopo dos arquivos Python rastreados em app/ e scripts/, manifesto
  SHA-256, limites de quantidade/tamanho, validação de caminhos,
  código analisado sem execução, repositório limpo e HEAD preservado.
  Emite regra, caminho e linha, nunca linhas de código ou valores.
  Qualquer achado ou evidência incompleta falha o passo. Não é SAST
  completo: sem análise de fluxo de dados, escopos/rebinding complexos,
  chamadas dinâmicas, SQL/XSS/SSRF abrangentes ou dependências nativas.
- Relatórios JSON emitidos nos logs do CI, não gravados no repositório.
  Sem novo serviço, token, permissões ou ação. O scanner pip-audit e
  Gitleaks anterior continua obrigatório e independente no Windows.

## Evidências locais

Foram conferidos através do hash Git 74 arquivos Python do head anterior,
com substituição local de dois arquivos modificados e adição do novo
script (75 arquivos candidatos analisados): zero ocorrências das regras
AST dirigidas. Não implica ausência de vulnerabilidades.
Testes unitários cobrem grafo, versões, dependência ativa, duplicação,
origens diretas, limites de escopo, detecção de padrões, não exposição
de conteúdo, Git real descartável, scanner e fechamento SQLite.

CI integral no novo head, inventário real das duas plataformas,
scanner histórico, SAST independente, DAST e gates operacionais pendentes.
Produção/staging bloqueados. O gate não autoriza publicação.
