# IND28-B — fronteira fechada de entrada/saída da IA

Candidato offline e sintético, schema SQLite 8 novo e domínio de HMAC
independente. Preserva os schemas 1–7, as APIs existentes e a política
IND28-A. Não monta endpoints, não migra dados, não executa LLM, não
ativa rede, ERP, INNA, serviços comerciais ou produção.

## Entrada: redução de superfície, não detecção universal

- Duas entradas no novo store: tópico enumerado ou frase controlada.
  A frase tem até 120 caracteres/240 bytes, aceita somente caracteres
  latinos portugueses permitidos, espaço e uma interrogação final.
  Normalização NFC e remoção de acentos para comparação por igualdade
  com 25 frases enumeradas que apontam para os oito temas existentes.
- Não existe fallback para prompt livre, busca aproximada, URL, arquivo,
  código, HTML, comando, identificador pessoal ou payload de documento.
  Controles invisíveis, caracteres não autorizados, pontuação adicional
  e tipos inesperados são recusados. Apenas o identificador enumerado
  resultante alcança o motor extrativo. O texto original e normalizado
  não são persistidos, refletidos no erro nem enviados ao gateway.
- MFA, autorização, isolamento de tenant, suspensão, política
  default-deny e quotas IND28-A permanecem exigidos antes da execução.
  O provider deve ser exatamente o mecanismo local permitido.
- Eventos fixos de rejeição de entrada/saída, sem texto livre.
  A rejeição de entrada não consome quota de execução; falhas no
  retorno do motor consomem a quota quando confirmadas na auditoria.

## Saída: contrato estrito com proveniência

- Manifesto explícito de IDs esperados por tópico, com ordem e quantidade.
  IDs de outros tópicos, duplicados, ausentes, trechos modificados,
  campos extras, prose divergente ou flags de ação/LLM/egress
  inconsistentes são rejeitados. A resposta devolvida é reconstruída
  exclusivamente a partir de trechos locais conhecidos.
- Resposta de erro genérica. Uma rejeição da saída registra dois eventos
  na mesma transação (guard_output_rejected e provider_failed).
  Falha de auditoria aborta ambos e não libera resposta.
- Não há execução de ações, ferramentas, comandos, SDKs ou conexões
  externas. Teste de conexão é evidência do caminho local, não um
  sandbox imposto pelo sistema operacional.

## Validação

`python -m unittest discover -s tests -p test_ai_secure_boundary.py -v`
ou `python -m pytest tests/test_ai_secure_boundary.py -q`.

Os testes exercitam todas as frases e temas, alfabetos/controles,
entradas semelhantes a instruções, campos pessoais sintéticos,
validação de tipos e limites, proveniência, autorização, quotas,
rollback, segregação de schema/domínio e auditoria sem payload livre.

## Pendências e limitações

Isto não é um filtro universal de prompt injection nem DLP geral:
a segurança depende da linguagem fechada e da base/versionamento
confiáveis. Não se afirma segurança de prompts livres ou de LLMs
externos, nem classificação de dados pessoais em textos arbitrários.
A base curada precisa de revisão humana quando alterada; qualquer
mudança nos trechos/rankings deve ser avaliada no manifesto. O limite
de capacidade do ledger e ausência de checkpoint externo são gates
existentes; volume malicioso de negativas pode esgotar a capacidade
e causar indisponibilidade. Ainda faltam integração HTTP com identidade
real, controle de egress por infraestrutura, cotas distribuídas,
classificação completa de dados, observabilidade, revisão externa,
CI com versões fixadas, LGPD, restauração e homologação comercial.
Nenhuma regra do scanner histórico foi alterada. Produção bloqueada.
