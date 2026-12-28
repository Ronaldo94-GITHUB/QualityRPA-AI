# IND16 — Gestão de custos industriais e produtividade

Módulo independente, demonstrativo e consultivo da QualityRPA AI V3. Não depende da INNA, não movimenta estoques, não emite pagamentos ou registros contábeis e não certifica economias realizadas.

## Configuração e contrato

Em ambiente local, definir `QUALITYRPA_COSTS_PATH` como caminho SQLite exclusivo, diferente de todos os demais bancos da aplicação. Sem caminho configurado as operações de registro e consulta do banco retornam HTTP 503. A página `/custos-industriais` requer chave de integração para consultar a API; não persiste a chave no navegador. Todas as operações de API são autenticadas. A base usa identidade própria, versão de esquema 1, transações SQLite e rejeita bases de outros módulos, inclusive colisões de caminhos configurados.

- POST `/api/v3/custos/centros` — código DEMO e categoria.
- POST `/api/v3/custos/estudos` — código DEMO, centro existente e compatível, responsável DEMO, data de referência, prazo de revisão e premissas tipadas.
- POST `/api/v3/custos/eventos` — mudança de estado esperada, ator DEMO, evidência DEMO e ID de operação.
- GET `/api/v3/custos/resumo`, `/detalhes?codigo=...`, `/indicadores?data_referencia=...`, `/contexto?tipo=...&codigo=...` — consultas.

Máximo de 100 centros e 400 estudos por banco. Todos os registros exigem confirmação explícita de simulação. Não aceitar dados reais, valores livres de texto, identificadores pessoais ou credenciais em premissas. Valores individuais em centavos inteiros BRL, não negativos e limitados a 1 bilhão; o investimento de ROI é estritamente positivo. Quantidades e minutos são inteiros limitados a 1 milhão, salvo limites específicos.

## Seis modelos

| Modelo | Fórmula / escopo |
|---|---|
| Produção | Minutos de máquina × taxa/h ÷ 60 + materiais + mão de obra + indiretos. Custo por unidade total e conforme; produtividade por hora e qualidade. Se não há conformes, custo por conforme é nulo. |
| Manutenção | Minutos de mão de obra × taxa/h ÷ 60 + peças + serviços + outros. Custo de oportunidade da parada calculado separadamente, não somado aos custos diretos. |
| COPQ | Unidades refugadas × custo unitário + minutos de retrabalho × taxa/h ÷ 60 + materiais de retrabalho + falhas externas + outros. |
| Desperdício | Quantidade declarada × custo unitário. Categorias de desperdício Lean e unidade explícita. |
| Custo-hora | Fixos anuais ÷ horas produtivas anuais + variáveis por hora. Horas de 1 a 8760. |
| ROI e payback | Economia mensal = custo atual − custo proposto; benefício líquido = economia mensal × horizonte − investimento. ROI simples = benefício líquido ÷ investimento × 100; payback = investimento ÷ economia mensal somente se positiva. Horizonte de 1 a 60 meses. |

A divisão de montantes monetários arredonda ao centavo mais próximo, com empates afastados de zero; percentuais e períodos apresentados com até duas casas. A taxa de máquina deve excluir outros custos declarados separadamente; todos os componentes devem pertencer ao mesmo escopo. As estimativas podem se sobrepor, inclusive COPQ, produção, desperdício e ROI, portanto **não há soma monetária entre estudos**. ROI é uma projeção simples, não inclui taxa de desconto, impostos, financiamento ou variação temporal; não representa fluxo de caixa certificado, garantia ou recomendação de investimento.

## Revisão e integração somente leitura

Rascunho → em revisão pelo responsável declarado → revisado/rejeitado por outro código DEMO. O responsável pode cancelar rascunhos; estados terminais não são alterados. Entradas originais imutáveis; repetir o mesmo ID de evento devolve o mesmo recibo; mudança de conteúdo com o mesmo ID é conflito. Isso demonstra segregação de códigos declarados, não autenticação individual verificada. Aprovação não autoriza ação financeira ou operacional.

A consulta opcional de contexto identifica apenas registros sintéticos existentes: PCP (produção), OS (manutenção), não conformidades (COPQ), Lean (desperdício/ROI) e ativos (custo-hora). Não importa valores, não altera os bancos de origem e não confirma a exatidão das premissas. A central empresarial inclui contagens atuais por tipo/estado, atrasos de revisão na data selecionada e proporção de ROI revisados com benefício estimado positivo. Não é reconstrução histórica dos estados nem total gerencial de custos.

## Validação

Testes de fórmulas, limites, arredondamento, ausência de denominador, ciclo de revisão, concorrência, idempotência de eventos, segurança HTTP, isolamento SQLite e leitura de contexto. O smoke test HTTP usa bancos descartáveis e dados sintéticos. Revisão visual manual permanece separada; produção e integração financeira real permanecem bloqueadas.
