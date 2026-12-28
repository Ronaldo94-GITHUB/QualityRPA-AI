# IND19 — Energia, recursos e sustentabilidade industrial

Módulo independente e local de estudos **sintéticos**. Não monitora medidores, não controla equipamentos, não publica relatórios ESG, não valida obrigações ambientais, não efetua lançamentos financeiros e não se conecta à INNA.

## Configuração e rotas

Use `QUALITYRPA_RESOURCES_PATH` apontando para SQLite exclusivo. Não reutilize bancos de outros módulos; o módulo verifica colisões, identidade e versão do schema. A página `/sustentabilidade` usa chave de integração em memória do formulário (não persiste no navegador).

APIs autenticadas:

- POST `/api/v3/sustentabilidade/estudos`: cenário e parâmetros.
- POST `/api/v3/sustentabilidade/eventos`: decisão declarada com estado esperado, ator, evidência, ID de operação e data.
- GET `/api/v3/sustentabilidade/resumo`, `/detalhes?codigo=DEMO-REC1`, `/indicadores?data_referencia=2026-12-29`.
- GET `/api/v3/sustentabilidade/contexto?tipo=producao&codigo=DEMO-OP1`: contexto somente leitura, também disponível para manutenção, equipamento e custos. Não importa valores, não vincula nem valida automaticamente os dados do estudo.

Todos os códigos são DEMO; não se aceitam textos livres, dados pessoais, unidades indefinidas ou números fora dos limites. Confirmação de simulação obrigatória. Até 400 estudos imutáveis; repetição idêntica retorna estado atual, payload diferente com mesmo código conflita. Transações serializam revisões concorrentes. Eventos idempotentes retornam o recibo original.

## Unidades, fórmulas e interpretação

A API recebe inteiros: Wh, litros, gramas de resíduos, unidades produzidas (até 1 milhão), tarifas em centavos/kWh ou centavos/m³ e fator inteiro g CO₂e/kWh. O painel converte kWh, m³ e kg (até três casas decimais). Quantidades não negativas; resíduos valorizados não podem exceder gerados. "Valorizados" é quantidade hipotética declarada, não comprovação de destinação.

- Energia: Wh / 1000 = kWh; intensidade = kWh / unidade.
- Água: litros / 1000 = m³; intensidade = L / unidade.
- Resíduos: g / 1000 = kg; intensidade = kg / unidade; valorização = valorizados / gerados × 100.
- Estimativa elétrica: Wh × fator g CO₂e/kWh / 1.000.000 = kg CO₂e. Fator e código de fonte sintética são obrigatoriamente pareados; nenhum fator oficial embutido. Não é inventário total, não inclui outras fontes ou escopos.
- Estimativas de custo: quantidade em kWh ou m³ × tarifa declarada; não incluem componentes de fatura não informados e não são lançadas em contabilidade. Arredondamento monetário para centavos.
- Linha de base opcional completa, com período anterior, sem sobreposição e mesma duração; presume-se mesmo equipamento, setor e produto informados. Redução de intensidade (%) = (intensidade base − atual) / base × 100. Metas opcionais de 0–100% usam comparação por produtos cruzados inteiros, não arredondamento da exibição. Uma redução negativa significa aumento de intensidade. Não implica economia absoluta nem causalidade. Ausência de dados ou denominador zero retorna nulo; zero informado permanece zero.

Exemplo sintético: 800 kWh, 100 unidades e linha de base de 1000 kWh, 100 unidades, resultam em 8 contra 10 kWh/unidade e redução de 20%. Com fator hipotético informado de 100 g CO₂e/kWh, estima-se 80 kg CO₂e apenas para a energia declarada.

## Revisão e painel

Rascunho → em revisão → revisado ou rejeitado. Responsável declarado pode submeter ou cancelar rascunho; código de revisor distinto pode aprovar/rejeitar. A data de evento não pode preceder o fim do período ou o evento anterior. A segregação é entre códigos declarados, não identidade individual autenticada. A aprovação registra decisão demonstrativa; não garante validade dos insumos, métricas ou metas.

Painel executivo (18 fontes): contagem de estudos por estado, revisões atrasadas, metas definidas em estudos revisados, percentual atingido e estudos revisados com estimativa de emissões. Não agrega consumos, emissões ou custos de cenários que podem sobrepor períodos e equipamentos. Data de referência avalia prazos no estado atual, não reconstitui o passado.

Testes unitários, HTTP e smoke em loopback descartável, CI Windows/Linux. Homologação visual e produção independentes do resultado automatizado.
