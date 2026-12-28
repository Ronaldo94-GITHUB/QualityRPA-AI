# IND06 — Compras e suprimentos (simulação local)

Configure um arquivo SQLite exclusivo para `QUALITYRPA_PURCHASING_PATH`, fora
do repositório, juntamente com `QUALITYRPA_INVENTORY_PATH` e
`QUALITYRPA_WORK_ORDERS_PATH`. Sem configuração, o módulo fica desabilitado.
A página `/compras` usa a chave de integração local em memória; não a armazena.
Todos os identificadores são sintéticos (`DEMO-`), sem contatos, CNPJ ou texto livre.

## Fluxo e regras

- Necessidades: maior déficit entre estoque mínimo e demanda consolidada das OS
  ativas, considerando saldo livre. Não são somados os dois déficits. Não considera
  prazo, lotes mínimos, futuras entregas ou reservas reais; é uma fotografia.
- Uma solicitação ativa por material, uma linha por solicitação, quantidade inteira
  limitada à falta no momento do cadastro e ao limite de estoque demonstrativo.
  Materiais sem cadastro não podem ser solicitados. Snapshots não são transações
  atômicas entre bancos independentes. O estado não é revalidado na aprovação.
- Fornecedores fictícios e propostas imutáveis por fornecedor/solicitação. Total
  = quantidade × preço unitário + frete, em centavos inteiros BRL. Ordenação por
  total, prazo e código; não escolhe automaticamente o menor preço.
- Aberta → aprovada, rejeitada ou cancelada; aprovada → recebida ou cancelada.
  Aprovação exige duas propostas, escolha explícita e confirmação de simulação.
  Responsável declarado na decisão de aprovação/rejeição/recebimento deve ser
  distinto do solicitante. Isso **não** é autenticação individual/RBAC.
- Recebimento integral fictício, sem nota fiscal, movimento de estoque, compra,
  pagamento, envio a fornecedor ou fechamento de OS. A necessidade pode reaparecer
  após recebimento, pois o saldo do almoxarifado não foi alterado.
- Códigos de registro e IDs de operações são idempotentes; transições são
  transacionais com verificação de estado e histórico paginado. Limites: 300
  solicitações, 200 fornecedores, 10 propostas por solicitação. Sem anúncios de
  compra real, exclusão, edição de cotação ou recebimento parcial.
- As APIs protegidas por chave de integração estão em `/api/v3/compras`:
  `/necessidades`, `/fornecedores`, `/cotacoes`, `/transicoes`, `/historico`.
  Respostas não autorizam execução operacional. Não usar dados reais; não há
  isolamento multi-tenant, autorização por papel ou criptografia do SQLite.
- Testes de núcleo, HTTP e smoke real em loopback usam bancos descartáveis.
  A homologação visual, identidade individual e produção permanecem pendentes.
