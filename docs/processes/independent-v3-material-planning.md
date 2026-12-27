# QualityRPA AI V3 — etapa IND01: planejamento de materiais

## Escopo

Candidato independente derivado de 2a983ce169517225e4a5c68f6f24b5a1bed4610e.
A linha V2 demonstrativa e a branch de integração INNA permanecem separadas.
O módulo não usa INNA, IA externa, ERP, serviços de compras ou bancos de dados.
O cálculo não aprova, reserva, encomenda ou movimenta estoque.

## Contrato local

- Dashboard: GET /materiais, acesso pelo menu industrial.
- POST /api/v3/materiais/planejar, protegido pela mesma chave de integração local.
- Até 100 códigos únicos DEMO-, quantidades inteiras de 0 a 1.000.000.
- A reserva não pode superar o estoque físico. Reservas representam outras
  necessidades; não duplicar a demanda planejada. Uma unidade por material.
- Recebimentos previstos e demanda referem-se ao mesmo horizonte, informado
  pelo usuário. O cálculo não valida datas, fornecedores ou disponibilidade real.
- Disponível atual = físico - reservado.
- Saldo projetado = disponível + recebimentos previstos - demanda.
- Falta sem recebimentos = max(0, demanda - disponível).
- Reposição sugerida = max(0, estoque mínimo - saldo projetado).
- Situação projetada: déficit se saldo < 0; abaixo do mínimo se saldo < mínimo;
  adequado nos demais casos. A falta sem recebimentos é exibida separadamente.
- Não somar unidades de materiais diferentes. Contadores são por material.
- Sem persistência, custos, preços, dados pessoais ou ações autônomas.

Exemplo: 12 físicos, 2 reservados, 4 recebimentos, demanda 15, mínimo 3:
disponível 10, saldo -1, falta sem recebimentos 5, reposição sugerida 4.

## Aceitação

Executar testes de cálculo, autenticação, validação e navegação, regressão
completa V2, smoke HTTP, auditoria de dependências/segredos e CI Windows/Linux.
Verificar no navegador os valores do exemplo e o aviso de revisão humana.
A aprovação local não equivale à homologação para cliente. Produção bloqueada.

Próximas etapas propostas: cadastro persistente e histórico de materiais,
planejamento de preventivas, aprovação de solicitações de compra, RBAC e
isolamento empresarial antes de dados reais, integração ERP somente autorizada.
