# QualityRPA AI V3 — IND02: estoque e almoxarifado

Candidato de evolução independente de IND01, sem alteração das branches V2 ou INNA.
O anterior foi aprovado em CI Windows/Linux, incluindo smoke HTTP e scanner Windows
(run 52120721435). A homologação visual local de IND01 não foi comprovada.

## Escopo

Apenas dados sintéticos, uma instância local, código DEMO-, até 200 materiais,
quantidades inteiras de 1 a 1.000.000 por movimento (saldos até 1.000.000).
Unidades declaradas UN, M, KG e L, sem conversões ou quantidades fracionárias.
Cadastro idempotente com saldo inicial zero, sem edição/exclusão nesta etapa.
Usar QUALITYRPA_INVENTORY_PATH apontando para arquivo SQLite dedicado fora do
repositório. A API recusa banco preexistente incompatível.
A chave local é compartilhada; não há autenticação individual ou RBAC neste módulo.

- Entrada aumenta o físico.
- Saída livre diminui o físico apenas se houver disponibilidade.
- Reserva diminui a disponibilidade sem diminuir o físico.
- Liberação cancela uma quantidade reservada.
- Consumo reservado reduz físico e reserva simultaneamente.
- Disponível = físico - reservado. Alerta quando disponível < mínimo.
- Movimentos e saldos confirmados na mesma transação SQLite BEGIN IMMEDIATE.
- ID de operação persistente: reenvio idêntico devolve o registro histórico,
  não o saldo atual; mesmo ID com outros dados retorna 409.
- Histórico ordenado por sequência, com filtro de código e cursor before;
  a página apresenta até 100 registros por vez.
- Em caso de resposta HTTP incerta, repetir a mesma operação na mesma página
  (o ID pendente fica em memória). Após recarregar, consultar o histórico antes
  de decidir repetir; não há recuperação automática de uma operação pendente.

## API e tela

- GET /estoque; link no dashboard industrial e planejamento de materiais.
- GET/POST /api/v3/estoque/materiais
- GET/POST /api/v3/estoque/movimentos
- X-API-Key obrigatório para as rotas de dados.
- Nenhuma compra, movimentação física ou gravação externa é executada.
- SQLite local não criptografado; não usar dados reais, pessoais ou de clientes.

## Homologação

1. Criar DEMO-FILTRO, UN, mínimo 3; saldo inicial 0.
2. Entrada 12; reserva 2; esperado físico 12, reservado 2, disponível 10.
3. Saída livre 11 deve ser recusada, sem alterar saldo.
4. Saída livre 8; físico 4, reservado 2, disponível 2, abaixo do mínimo.
5. Consultar histórico e reabrir painel para confirmar persistência.
6. Regressão completa, smoke HTTP com banco descartável, auditoria, CI Windows/Linux.
7. Revisão humana e produção bloqueada. Próxima etapa sugerida:
   planejamento de manutenção e preventivas com demanda de materiais.
