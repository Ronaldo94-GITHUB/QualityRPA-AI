# QualityRPA AI V3 — IND04: ativos e planos preventivos recorrentes

Evolução independente de IND03 (418 testes, 104 subtestes em Windows/Linux; CI
52197395836). Nenhuma alteração nas branches V2 ou INNA. Produção bloqueada.

## Cadastro demonstrativo

- GET /ativos: painel de equipamentos, planos, conclusão e programação.
- GET/POST /api/v3/ativos: catálogo de até 200 TAGs sintéticas DEMO-,
  categoria, setor, localização, criticidade. Cadastro idempotente, sem edição
  ou exclusão nesta etapa.
- GET/POST /api/v3/ativos/planos: até 100 planos com equipamento cadastrado,
  tipo, prazo inicial, duração, periodicidade de 1 a 365 dias e até 20 materiais
  únicos. Herda prioridade do ativo. Repetir cadastro não reinicia ciclo.
- GET/POST /api/v3/ativos/conclusoes: confirmação sintética manual, não ordem
  de serviço. Data de conclusão e vencimento esperado; próximo vencimento =
  conclusão + periodicidade. Admite atraso e antecipação até periodicidade - 1
  dias antes do vencimento, desde que posterior à última conclusão.
  Registra apenas o próximo ciclo, não gera retroativamente ciclos perdidos.
  Datas entre 2000 e 2100. Operação repetida exatamente retorna o registro
  anterior. ID divergente ou conclusão de ciclo já encerrado retorna 409.
  Histórico paginado, filtro plano e cursor before.
- POST /api/v3/ativos/programar: usa o motor PCM IND03 e fotografia do estoque
  demonstrativo para programar o próximo ciclo de cada plano. Sem planos, 409.
  Não gera ordens, reservas, baixas ou compras; não verifica equipe ou segurança.

Todas as rotas de dados exigem a chave local. Banco SQLite separado, configurado
via QUALITYRPA_ASSETS_PATH; não usar o mesmo arquivo de inventário, histórico,
automação ou auditoria. Recusa arquivo incompatível; transações BEGIN IMMEDIATE
com chave estrangeira e unicidade do ciclo. Ambiente CI define arquivo temporário
descartável. Nenhuma integração com INNA, ERP ou provedor externo.

A chave é compartilhada e o banco não é criptografado. Não usar dados operacionais,
pessoais ou reais do cliente. A conclusão é apenas uma declaração de demonstração,
não uma autorização, ordem de serviço, consumo ou evidência de execução física.
Em caso de resposta incerta, repetir pelo botão da mesma página com o mesmo ID;
após recarregar, verificar o histórico antes de tentar novo registro.

## Validação

Unitários: concorrência e reenvio, preservação do banco, vencimento, histórico,
validação e alocação compartilhada. HTTP: autenticação, colisão de caminhos,
registro de catálogo e plano, conclusão idempotente e programação somente leitura.
Smoke real loopback com inventário e ativos separados. CI Windows/Linux e auditoria
Windows. Verificação do JavaScript não equivale a teste visual de navegador.

Próxima etapa sugerida: ordens de serviço demonstrativas, estados e revisão humana,
vinculação com plano/ciclo e histórico, antes de qualquer execução operacional.
