# QualityRPA AI V3 — IND03: PCM preventivo consultivo

Evolução independente da etapa IND02-R1. O armazém de demonstração permanece
inalterado. Somente códigos DEMO-, sem dados reais ou pessoais.

## Contrato
- GET /pcm, disponível pelo menu industrial e de estoque.
- POST /api/v3/pcm/programar, autenticado com a chave local de integração.
- Data de referência e vencimentos ISO YYYY-MM-DD, de 2000 a 2100.
- Horizonte inclusivo: referência + (dias - 1), de 1 a 90 dias.
- Até 100 preventivas distintas, 20 materiais distintos por preventiva,
  quantidade inteira entre 1 e 1.000.000, duração de 1 a 1440 minutos.
- Tipos de serviço predefinidos. Equipamentos declarados, sem cadastro mestre ainda.
- Tarefas atrasadas entram no escopo, tarefas após o horizonte ficam excluídas.
- Computa fotografia do saldo disponível (físico menos reservado) do inventário.
- Ordem simulada: criticidade, vencimento, código. Não é ordem operacional.
- Alocação virtual somente se todos os materiais da tarefa estiverem disponíveis;
  tarefa bloqueada não retém saldo de forma parcial. Nenhuma reserva persistida.
- Material não cadastrado tem saldo zero, unidade desconhecida.
- Demanda consolidada é total no horizonte, incluindo tarefas bloqueadas.
  Falta total = max(0, demanda - disponível inicial). Não duplica inventário
  por tarefa, não soma unidades de materiais diferentes.
- Não há avaliação de capacidade de técnicos, calendário de turno, riscos, custos,
  ordens de serviço, compra, ERP, aprovação ou gravação externa.
- O plano não é salvo nesta etapa; não altera estoque nem histórico de movimentos.

Próxima subetapa sugerida: cadastro de equipamentos, plano preventivo persistente,
calendário, revisão humana e histórico. Dados reais exigem autenticação individual,
isolamento empresarial e controles adicionais.

## Testes
Regressão unitária de horizonte, criticidade, falta, alocação, repetição e validação;
HTTP protegido, snapshot sem efeitos no inventário, smoke real loopback em CI,
auditoria Windows e regressão Linux/Windows. Produção bloqueada.
