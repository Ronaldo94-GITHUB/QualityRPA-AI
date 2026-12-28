# IND18 — Gestão de riscos e continuidade dos negócios

Módulo independente, local e demonstrativo. Não é um sistema de segurança ocupacional, resposta a emergências, certificação, avaliação técnica real ou execução de planos de continuidade. Não interage com a INNA, equipamentos, infraestrutura de TI ou sistemas externos.

## Configuração e API

Configurar `QUALITYRPA_RISK_PATH` para um SQLite exclusivo. Ausência de configuração, colisão com um banco existente de outro módulo, identidade/schema incompatível ou indisponibilidade retornam 503 nas operações do banco. A página `/riscos` não persiste a chave de integração. Todas as APIs exigem autenticação com a chave. O contexto de outros módulos é somente leitura.

- POST `/api/v3/riscos/registros` — cenário, categoria, responsável, datas declaradas e notas inteiras de 1 a 5.
- POST `/api/v3/riscos/mitigacoes` — risco existente, estratégia e código de controle hipotético.
- POST `/api/v3/riscos/incidentes` — risco existente, categoria e impacto declarado.
- POST `/api/v3/riscos/continuidade` — risco existente, código de cenário/procedimento e objetivos RTO/RPO em minutos.
- POST `/api/v3/riscos/eventos` — código, tipo, estado esperado, ação, ator/evidência DEMO e data declarada.
- GET `/api/v3/riscos/resumo`, `/detalhes?tipo=risco&codigo=DEMO-R1`, `/indicadores?data_referencia=...`, `/contexto?tipo=producao&codigo=DEMO-OP1`.

Validação estrita; códigos DEMO, sem textos livres ou dados pessoais; confirmação de simulação explícita. Até 300 riscos, 600 mitigações, 500 incidentes, 300 planos de continuidade, 50 eventos por registro; devoluções e reaberturas limitadas antes do limite total para preservar possibilidade de conclusão. Criações são imutáveis; repetição idêntica retorna o estado atual. Eventos idempotentes retornam o recibo original por ID e conteúdo; alteração do conteúdo conflita. Transações SQLite serializam mudanças concorrentes. Datas de eventos não retrocedem; são declaradas, não verificadas.

## Matriz de demonstração

Pontuação = probabilidade × impacto; ambas de 1 a 5. Convenção interna de demonstração: 1–4 baixo, 5–9 moderado, 10–16 alto, 17–25 crítico. Não é critério normativo nem recomendação de segurança. A matriz visual representa a quantidade de cenários ativos em cada uma das 25 células. A classificação residual declarada substitui a inerente no painel somente no estado monitorado após revisão; pode aumentar ou diminuir. Reabertura restaura a classificação inerente no painel, sem apagar os recibos anteriores.

## Fluxos

- Risco: identificado → em tratamento → em revisão → monitorado. Envio para revisão exige ao menos uma mitigação revisada, todas as demais revisadas ou canceladas e datas compatíveis. Responsável submete o par residual; outro código declara aprovação ou devolução. Responsável pode reabrir avaliação monitorada e cancelar cenário identificado sem dependentes.
- Mitigação: planejada → em simulação → em revisão → revisada. Só cadastrada enquanto risco está identificado/em tratamento. Não comprova execução ou eficácia de controle. Cancelamento antes de revisão.
- Incidente: aberto → em análise → em revisão → encerrado (cenário fictício). Cancelamento antes de revisão; devolução permitida por revisor.
- Continuidade: planejado → em simulação → em revisão → revisado. RTO (tempo objetivo de recuperação) deve ser positivo; RPO (perda temporal de dados objetivo) pode ser zero. Ambos em minutos inteiros, até 525600. O responsável informa os valores declarados do exercício; outro código revisa. Metas atingidas somente quando os dois resultados não excedem os objetivos respectivos. Aprovação do exercício não significa que as metas foram atingidas; nenhum sistema é restaurado.

Identidades de atores não verificadas: a segregação ocorre apenas entre códigos declarados e não substitui RBAC/autenticação individual real. Não existem comandos reais de mitigação, resposta, contingência ou restauração. A consulta opcional de PCP, OS e não conformidade não valida vínculo e não modifica ou calcula riscos automaticamente.

## Indicadores e homologação

Contagem de riscos por classificação e estado atual, atrasos de revisão/mitigação/incidente/exercício, incidentes encerrados e percentual de exercícios revisados com ambas as metas atingidas; denominador vazio retorna nulo. Data de referência compara prazos, não reconstitui estado histórico. Central empresarial recebe indicadores escalares e alertas demonstrativos, sem duplicar as células da matriz. Testes unitários, HTTP e smoke real em loopback com SQLite descartável; segurança e regressão Windows/Linux no CI. Revisão visual e implantação permanecem separadas.
