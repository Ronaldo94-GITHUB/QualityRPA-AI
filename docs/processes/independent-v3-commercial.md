# IND17 — Gestão comercial e atendimento (CRM)

Módulo demonstrativo independente, sem INNA, ERP, cobrança, faturamento, remessa, alteração de estoque ou contato externo. A central empresarial lê seus indicadores sem modificar a base.

## Configuração e contratos

Definir `QUALITYRPA_CRM_PATH` para uma base SQLite exclusiva no ambiente local. Sem configuração as operações do banco retornam 503. Identidade de aplicação e versão 1 próprias; banco incompatível ou em colisão com outro caminho configurado é recusado. A página `/comercial` não persiste a chave no navegador. Todos os endpoints abaixo requerem chave de integração, inclusive o contexto.

- POST `/api/v3/comercial/clientes`: código DEMO, segmento e porte.
- POST `/api/v3/comercial/oportunidades`: cliente existente, produto DEMO, quantidade inteira positiva, valor estimado em centavos BRL, origem, responsável e datas declaradas.
- POST `/api/v3/comercial/pedidos`: uma solicitação por oportunidade ganha, herda cliente, produto e quantidade, referências PCP/logística opcionais. Não é pedido de venda, faturamento ou entrega.
- POST `/api/v3/comercial/atendimentos`: cliente existente, categoria, prioridade e prazo; pedido opcional aprovado em simulação e do mesmo cliente.
- POST `/api/v3/comercial/eventos`: tipo, código, operação, estado esperado, ação, ator/evidência DEMO e data declarada.
- GET `/api/v3/comercial/resumo`, `/detalhes?tipo=pedido&codigo=DEMO-P1`, `/indicadores?data_referencia=2027-01-01`, `/contexto?ordem=DEMO-OP1&separacao=DEMO-PICK1`.

Sem nomes, CPF/CNPJ, telefone, e-mail ou descrição livre: somente códigos e categorias sintéticos permitidos. Máximo de 200 clientes, 500 oportunidades, 500 solicitações e 500 atendimentos. Confirmação explícita de simulação necessária, entradas originais imutáveis, reenvio da criação idêntica retorna estado atual; reenvio do mesmo evento com conteúdo idêntico retorna recibo original, conteúdo diferente conflita. SQLite transacional serializa mudanças concorrentes. Limite de 50 eventos por registro e devoluções limitadas para reservar possibilidade de conclusão.

## Ciclos

- Oportunidade: prospecção → qualificação → proposta → negociação → ganha/perdida. Responsável avança; decisão final por outro código DEMO. Responsável pode cancelar oportunidade ativa.
- Solicitação: solicitada → aprovada em simulação/rejeitada por outro código DEMO; responsável pode cancelar enquanto solicitada.
- Atendimento: aberto → em atendimento → em revisão pelo responsável; revisor de código distinto pode devolver ou encerrar. Responsável pode cancelar aberto/em atendimento. Encerramentos, cancelamentos, perdas, ganhos e decisões de pedido são terminais.
- Não aceitar data de evento anterior à abertura/último evento. Solicitação após ou no dia da decisão de oportunidade, atendimento ligado após ou no dia da decisão da solicitação. Datas são declaradas e podem ser simuladas; identidade e data operacional não verificadas. Segregação de códigos não substitui RBAC multiusuário real.

## Métricas e contexto

Conversão = ganhas / (ganhas + perdidas); cancelamentos e oportunidades ativas não entram no denominador. SLA = atendimentos encerrados até a data-limite / todos os encerrados; cancelados e ativos excluídos. Denominador vazio retorna nulo. Atrasos comparam prazo estritamente anterior à data de referência somente em estados ativos. Indicadores representam estados atuais, não reconstrução histórica. Valores estimados não são receita e não são agregados como faturamento. A referência PCP e a separação são opcionais e declaradas. Consultas abrem os bancos de produção/logística somente leitura; não verificam vínculo com o pedido comercial, não confirmam entrega, não reservam ou movimentam estoque. Não há preço importado nem comunicação com clientes.

## Homologação

Testes de ciclo, validação estrita, segregação de códigos, concorrência, idempotência, datas, denominadores, isolamento e consultas sem mutação. Smoke HTTP real em loopback com bases sintéticas descartáveis, consolidação executiva e auditoria CI. Homologação visual manual é separada. Produção bloqueada.
