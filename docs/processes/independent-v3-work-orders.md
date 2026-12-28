# QualityRPA AI V3 — IND05: ordens de serviço demonstrativas

Evolução de IND04 (431 testes, 111 subtestes, CI 52198309357). Branch independente,
sem alteração V2 ou INNA. Dados sintéticos DEMO- exclusivamente, produção bloqueada.

## Contratos e fluxos

- GET /ordens-servico, navegação pelo dashboard e ativos.
- GET/POST /api/v3/os: cadastro e consulta, filtro status/equipamento.
  Até 300 ordens. Cadastro idempotente por código com corpo equivalente.
- Preventiva: equipamento e plano cadastrados, ciclo informado precisa ser o
  próximo vencimento na fotografia lida na abertura. Herda criticidade, prazo,
  duração e materiais. Uma OS por plano/ciclo, inclusive terminal/cancelada.
  O vínculo é uma fotografia consultiva, não transação distribuída entre bancos.
- Corretiva: equipamento cadastrado, tipo de falha predefinido, data de prazo,
  duração inteira, prioridade não inferior à criticidade do ativo, até 20
  materiais únicos. Não contém dados pessoais, descrições livres ou custos.
- POST /api/v3/os/transicoes: ação explícita, responsável sintético declarado,
  confirmação true, estado esperado e ID de operação.
  Abertura -> aprovação, rejeição ou cancelamento.
  Aprovação -> atendimento ou cancelamento.
  Atendimento -> conclusão ou cancelamento. Estados terminais não reabrem.
  Reenvio idêntico retorna registro anterior; estado obsoleto ou ID conflitante
  retorna 409. O responsável declarado não é identidade individual verificada.
- GET /api/v3/os/historico: eventos paginados por sequência, filtro código.
- GET /api/v3/os/materiais: fotografia das OS abertas/aprovadas/em atendimento e
  do estoque disponível. Alocação virtual por criticidade, prazo e código, sem
  duplicar saldo; ordem com falta não retém saldo parcial. Ordens terminais
  ficam fora da demanda. Nenhuma reserva é criada; os resultados não bloqueiam
  nem autorizam a transição fictícia.

Banco dedicado QUALITYRPA_WORK_ORDERS_PATH, diferente dos demais. Identidade
SQLite, transações BEGIN IMMEDIATE, unicidade do código/ciclo/ID de operação,
estado esperado e histórico na mesma transação. CI usa banco descartável.
Sem edição ou exclusão. Chave local compartilhada e dados não criptografados.
Não usar dados reais. O fluxo registra apenas estados locais fictícios;
conclusão não atualiza recorrência do ativo automaticamente, não baixa material,
não aprova despesa, não envia ordens reais. A programação deve ser conferida
se os planos mudarem após a abertura. Se resposta incerta, repetir a transição
pelo botão com mesmo ID na mesma página; após recarregar, consultar histórico.

## Validação
Testes de concorrência, estado, vínculo, repetição, prioridade, materiais e
preservação de bancos. Smoke HTTP real com dados descartáveis e CI Windows/Linux.
Validação sintática do JS, não homologação visual de navegador.
Próxima etapa: solicitações de compras/suprimentos consultivas e revisão humana.
