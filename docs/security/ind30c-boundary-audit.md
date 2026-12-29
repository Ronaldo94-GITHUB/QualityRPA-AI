# IND30-C — reconciliação Windows e matriz adversarial ASGI

Candidato independente, somente sintético/local; sem deploy, merge,
autorização comercial, alteração de produção ou testes contra terceiros.

## CI anterior 52621828117 (dd1e876)

- Linux: 854 testes e 1031 subtestes aprovados, 1 aviso; PostgreSQL RLS
  descartável aprovado.
- Inventário e política AST: 31 componentes Linux, 32 Windows, ambos
  PASS na etapa IND30-B. Inventários refletem venvs distintos; isto
  não significa que CVEs, licenças ou cadeias nativas estejam auditadas.
- Windows: 172 testes e 136 subtestes aprovados; 1 falha em
  test_real_git_scope_and_dirty_rejection. O erro WinError 32 anterior
  não reapareceu. Traceback: raiz de temporário Windows com alias 8.3,
  comparada a filho resolvido; UNSAFE_SOURCE_PATH. O scanner não chegou
  a executar devido à falha anterior.
- Correção: canonicalizar raiz e topo Git antes da comparação, exigir
  raiz exata, validar estágio/modo de arquivos Python no índice,
  recusar entradas não regulares, submódulos/symlinks e elementos de
  travessia. Recusar symlinks/junções em componentes do caminho, verificar
  containment real e estado Git. Sem relaxar as restrições de segurança.
  Testes locais com alias de caminho, raiz incorreta, modos de índice,
  travessia e estado sujo; Windows precisa confirmar.

## Matriz de proteção da fronteira HTTP

21 testes em tests/test_ind30c_boundary_matrix.py exercitam o middleware
real LocalSecurityBoundary com downstream espião, sem rede, servidor
externo, credenciais ou registros de negócio. Tentativas sintéticas
em quatro modos de piloto: rotas legadas, origem proibida/duplicada,
proxy e peer remoto, contextos de identidade, query, chave legada,
auth duplicada, host ambíguo, modo inválido, WebSocket, enquadramento
ambíguo, tamanho declarado/streamed, desconexão e preservação do corpo
permitido. As negativas verificam ausência de despacho ao downstream
e cabeçalhos defensivos. Não há alteração no middleware. Não é DAST
de uma infraestrutura real; não cobre parser de proxy, TLS, WAF,
browser, endpoints comerciais ou revisão independente.

CI direcionado inclui a matriz e os 9 testes existentes do parser de
relatórios de segurança. O scanner Windows continua obrigatório, sem
supressão ou allowlist, e no candidato passa a ser tentado mesmo se
uma etapa anterior falhar (desde que dependências tenham sido
instaladas e execução não cancelada). A checagem de árvore limpa
também é tentada após falhas, se houve checkout. O comportamento dos
outros pushes mantém o requisito de sucesso anterior. Não há
continue-on-error nem promoção. Uma falha permanece falha.

## Gates restantes

CI novo head, pip-audit, scanner de segredos histórico e atual, revisão
da ocorrência sintética histórica, SAST/DAST independente, inventário
amplo, staging TLS, isolamento operacional, recuperação PostgreSQL e
revisão humana. A ocorrência histórica continua bloqueante: nenhuma
reescrita de histórico ou supressão foi feita. Nenhum deploy real.
