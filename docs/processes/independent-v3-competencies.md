# IND20 — Competências, treinamentos e desenvolvimento

Módulo independente de **simulação**. Perfis, funções, evidências e treinamentos são códigos DEMO, não pessoas reais, prontuários, registros profissionais ou dados pessoais. Não realiza recrutamento, avaliação de desempenho real, sanções, recomendações de demissão, promoção, alocação operacional, verificações legais ou liberação para atividades. Não integra a INNA.

## Configuração

Configure `QUALITYRPA_SKILLS_PATH` para SQLite exclusivo. O banco tem identidade própria, versão 1, esquema separado e proteção contra colisões inclusive aliases/hard links reconhecidos. A página `/competencias` recebe chave de integração sem persistência no navegador. Todas as APIs abaixo exigem chave.

- POST `/api/v3/competencias/funcoes`: função, área, requisitos (1–12 competências distintas).
- POST `/api/v3/competencias/avaliacoes`: perfil fictício, função, responsável, data, prazo e observação explícita de todos os requisitos.
- POST `/api/v3/competencias/planos`: avaliação revisada, competência existente, treinamento, modalidade, duração planejada, responsável e prazos.
- POST `/api/v3/competencias/eventos`: transição com estado esperado, ID de operação, ator, evidência e data declarados.
- GET `/api/v3/competencias/resumo`, `/detalhes?tipo=avaliacao&codigo=DEMO-AV1`, `/matriz?codigo=DEMO-AV1&data_referencia=2026-12-27`, `/indicadores?data_referencia=2026-12-27`.
- GET `/api/v3/competencias/contexto?tipo=producao&codigo=DEMO-OP1`: consulta somente leitura (também manutenção e qualidade); não infere competências a partir de produção, falhas ou qualidade.

Limites: 100 funções, 400 avaliações, 500 planos. Registros originais imutáveis; repetição idêntica retorna o estado atual. Uma avaliação por função/perfil/data; um plano por avaliação/competência. Para nova avaliação, use data e código distintos. Revisões e idempotência transacionais; repetição de evento idêntico retorna o recibo original, alteração de payload conflita.

## Matriz demonstrativa

Níveis internos: requerido de 1 a 4; declarado de 0 a 4 ou nulo (sem avaliação). Nivel conhecido exige código de evidência hipotético. Requisitos que exigem validade pedem data declarada para nível conhecido; os demais não aceitam data de validade. Validade no próprio dia ainda é vigente. Vencimento ocorre quando a data de referência ultrapassa a validade declarada. Janela de alerta inclusiva de hoje até 30 dias. A data de referência não pode preceder a avaliação.

Lacuna de nível = máximo entre zero e nível requerido menos nível declarado; se ausente, nulo. A situação exibida é sem avaliação, vencida, lacuna ou atende declarado (nessa ordem de prioridade). Validade vencida e lacuna de nível podem coexistir nos indicadores. A matriz é uma prévia enquanto não houver revisão na data informada; não comprova aptidão ou conformidade.

## Revisão e desenvolvimento

Avaliação: rascunho → em revisão → revisado ou rejeitado. Plano: planejado → em revisão → revisado ou rejeitado. Responsável declarado pode submeter ou cancelar antes de revisão; código diferente declara aprovação ou rejeição. Eventos não podem retroceder no tempo. A segregação por códigos não equivale a identidades autenticadas individualmente.

Plano vinculado a avaliação revisada e competência existente; pode atender lacunas, renovação ou desenvolvimento contínuo. Ao submeter, informa minutos realizados declarados (1–100000), não necessariamente iguais aos planejados. A revisão não comprova presença/capacidade e não altera a matriz ou a validade; para registrar mudanças, faça nova avaliação independente.

## Indicadores executivos

A central tem 19 fontes. A cobertura conta requisitos que atendem o nível declarado e não estão vencidos / total de requisitos das últimas avaliações revisadas por par perfil-função (data de avaliação e revisão até a referência); sem avaliações retorna nulo. Não é índice de produtividade ou elegibilidade de trabalhadores. As estatísticas de validades e lacunas podem se sobrepor. Contagens de registros e pendências refletem o estado atual; não são reconstrução histórica. Minutos de planos revisados são declarações acumuladas, não horas de trabalho verificadas. Não há agregação ou ranking de pessoas reais.

Testes unitários, HTTP e smoke em loopback descartável, CI Windows/Linux. Revisão visual e promoção para produção são etapas separadas.
