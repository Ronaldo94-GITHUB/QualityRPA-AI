# IND31-B-R1 / IND31-C-PREP — correção de regressão e análise histórica

## Evidência do candidato anterior

Run 52663686917, tentativa 1, head 76edf38aece8299cd496bfbb0523b0857484edb9:
- Linux e Windows: 261 testes aprovados, 1 falha, 1075 subtestes aprovados na etapa de segurança específica.
- Causa: teste de igualdade da lista explícita de branches do scanner ainda não incluía a branch IND31-A autorizada pela IND31-B.
- PostgreSQL descartável com RLS: job aprovado.
- Windows: 32 dependências auditadas, zero achados; 286 arquivos rastreados, zero achados no snapshot; histórico com um achado; árvore inalterada.
- A regressão integral e os smokes posteriores não executaram. O run não certifica o candidato.

## Correção

Atualiza apenas a expectativa explícita do teste de branches para incluir a branch já habilitada na IND31-B. Adiciona regressão de relatório sanitizado para confirmar que um achado em fixture histórica permanece REVIEW_REQUIRED. Não altera scanner, critérios de homologação, workflow, credenciais ou código de negócio.

Validação local da seleção exata de 12 arquivos de testes da etapa específica: 262 testes via unittest aprovados após a correção da expectativa; arquivo de supply chain reexecutado com o novo teste: 23 aprovados. Ambiente local distinto do CI, sem pytest; não é substituto da regressão integral do novo SHA nem auditoria de dependências.

## IND31-C-PREP: achado histórico, análise contextual preliminar

Regra: generic-api-key. Arquivo tests/test_identity_core.py, linha 21, commit 9809365b060bfac4bcce9748936dfa9acb4ab3df.
O arquivo histórico mostra uma senha literal em setUp de unittest, usada para provisionamento e login de uma identidade de teste com SQLite em TemporaryDirectory e verificação de ausência de texto simples no banco. O arquivo atual no candidato usa geração aleatória por secrets.token_urlsafe(32). Nenhum valor histórico foi reproduzido neste documento.

A análise contextual é consistente com uma fixture local de teste; não comprova ausência de reutilização, exposição ou uso externo. Não houve validação independente da origem, nem autorização de exceção. O achado continua REVIEW_REQUIRED; nenhum filtro, allowlist de achados, alteração de histórico, revogação ou rotação de credenciais foi executado.

Pendências: reexecução integral do CI do novo SHA, revisão independente da origem e escopo do achado, tratamento autorizado se necessário, reconciliação de evidências do mesmo run e aceite humano. Staging e produção permanecem BLOCKED. Sem integração com INNA.
