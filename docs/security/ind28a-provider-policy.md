# IND28-A — controle de provedores de inteligência artificial

Candidato offline e sintético do QualityRPA AI V3. Novo schema SQLite 7,
criado exclusivamente em arquivo novo, com domínio HMAC próprio.
Nenhum serviço externo, SDK de LLM, credencial de provedor, URL dinâmica,
endpoint HTTP, migração, INNA ou ambiente hospedado é ativado. A IND27-B
continua com o schema 6 e o mesmo domínio de assinatura anterior.

## Política e execução

- Default deny por tenant. Apenas o administrador autenticado com MFA
  e concessão explícita ao módulo inteligência pode habilitar/desabilitar
  o mecanismo local. As consultas exigem sessão vigente, tenant ativo
  e concessão ao módulo. Identidade e tenant vêm da sessão, nunca
  de parâmetros fornecidos pelo solicitante.
- O único identificador executável é `local_extractive`, que usa o
  gateway extrativo existente com `provider=None`. Não recebe prompts
  livres; aceita somente oito temas fixos, sem URLs, callback, modelo
  arbitrário ou payload de documentos. Toda tentativa de outro provedor
  é recusada antes de chamar o gateway.
- Política e uso são determinados pelos eventos autenticados e validados
  da cadeia IND27-B. Não existe tabela de configuração/contadores
  paralela que possa ser alterada sem conferir a cadeia. Eventos de
  ativação, desativação, negação, limite, sucesso e falha usam nomes
  fixos e não incluem entrada, resposta, exceção livre ou credencial.
- Quotas por dia UTC: até 20 consultas por empresa e 5 por usuário,
  contabilizando conclusão ou falha do executor local. Valores iniciais
  do piloto, não limites comerciais nem cobrança. A troca de política
  não reinicia a quota; concorrência e escrita são serializadas.
  Suspensão/retirada/reativação desabilitam o provedor até nova aprovação.
  Relógio retrocedendo em relação ao evento mais recente bloqueia
  operações de política; hora de sistema continua uma dependência confiável.
- Respostas construídas exclusivamente a partir dos trechos exatos
  da base local curada, após verificação de IDs e conteúdo. Resultado
  indica revisão humana obrigatória, sem ação autorizada e sem LLM.
  Nenhuma resposta é devolvida se a auditoria falhar. A consulta é
  computação local sem efeitos externos; o rollback não apaga a execução
  em memória. Erro do motor usa exceção genérica.
- Não há cobrança, tráfego para terceiros, transferência internacional
  de dados, retenção de prompts ou execução industrial.

## Validação

`python -m unittest discover -s tests -p test_provider_policy.py -v`
ou `python -m pytest tests/test_provider_policy.py -q`.

Fixtures descartáveis usam SQLite, geração de chaves em memória,
MFA e autorização reais do piloto. Os testes cobrem default deny,
escopo empresarial, grants, papéis, reativação, modos antigos, HMAC,
cotas, concorrência, persistência, falha de auditoria e ausência de
chamada do gateway em solicitações externas. A simulação de bloqueio
de conexão verifica o fluxo local; não constitui sandbox de rede.

## Limites e próximos gates

Este módulo não é gateway real de provedores comerciais nem proteção
completa contra prompt injection/DLP. A implementação não altera a
API legacy global, tampouco monta o schema 7 na API HTTP. A custódia
externa da chave e do último checkpoint permanece um requisito,
assim como captura mais ampla de eventos de falha. Sem checkpoint
mais recente, não há garantia contra rollback do banco, inclusive
da política e do consumo de quota. O limite de 10.000 eventos da
auditoria permanece; sem expurgo automático. A ativação futura de
qualquer provedor exigirá autorização explícita, isolamento de egress,
política de regiões/contratos/retenção, cofre real, timeouts,
limites distribuídos de tokens/custos, proteção de payload, testes
de segurança e homologação. Produção permanece bloqueada.
