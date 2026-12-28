# IND14 — Lean Manufacturing e Kaizen

## Escopo independente

Módulo demonstrativo local de melhoria contínua. Não depende da INNA, de IA
externa, de ERP nem de comandos industriais. Chave de teste em memória do
painel; use a mesma chave do runtime, nunca uma credencial real no navegador.

Configure `QUALITYRPA_LEAN_PATH` como um novo arquivo SQLite separado das
outras bases (por exemplo, na pasta de dados local). Sem configuração, a API
retorna 503. Identidade de aplicação e versão de esquema verificadas antes
de uso. Proteção contra alias de caminho e hard links. Não há migrações de
bancos anteriores.

## Ferramentas

| Tipo | Dados declarados | Resultado teórico |
|---|---|---|
| Kaizen | Oito classes de desperdício, indicador, unidade, base, meta, direção | Comparação com meta, somente após revisão de resultado declarado |
| Spaghetti | Dois percursos em coordenadas cm, endpoints iguais, até 30 pontos | Distância euclidiana somada por segmento e redução percentual |
| SMED | Até 20 etapas, tempos e categorias interna/externa declaradas | Totais, tempo interno/externo e reduções; sem validar reclassificação |
| Kanban | Demanda un/h, reposição min, segurança %, contentor un | Teto de demanda × reposição × fator / capacidade, unidades teóricas |
| Trabalho padronizado | Processo, revisão sequencial, até 20 códigos de etapa/controle, tempos e takt | Soma dos tempos, saldo e comparação com takt |

A comparação SMED é aritmética; não classifica tarefas automaticamente e
não permite converter atividade interna real em externa nem operar máquina.
Spaghetti não é engenharia de layout/segurança. O Kanban supõe demanda
constante, sem reservas ou movimentação. Uma revisão Lean concluída não
torna um documento vigente, não certifica um processo ou uma melhoria
real e não substitui a avaliação técnica de riscos.

## API, revisão e gestão visual

- `GET /lean` — painel, métricas, oito desperdícios, estudos, quadro de
  status, desenho dos percursos e eventos de revisão.
- `POST /api/v3/lean/estudos` — criação imutável por código DEMO, tipo
  discriminado, confirmação de simulação, prazo e responsável declarado.
- `GET /api/v3/lean/estudos`, `GET /api/v3/lean/detalhes?codigo=DEMO-L1`.
- `POST /api/v3/lean/eventos` — operação única idempotente, estado
  esperado, ator/evidência declarados. Apenas responsável submete (resultado
  inteiro obrigatório somente para Kaizen) ou cancela rascunho. Ator de
  código distinto aprova/rejeita estudo em revisão. Identidades declaradas,
  não autenticação individual de pessoas. Evento repetido retorna recibo
  armazenado; mudanças conflitantes retornam 409.
- `GET /api/v3/lean/indicadores?data_referencia=2027-01-01` — snapshot
  atual, data compara prazos; metas atingidas incluem apenas Kaizens
  concluídos em revisão simulada. Denominadores vazios retornam null.
- Central empresarial lê somente agregados da 13ª fonte, sem criar arquivo
  nem alterar outras bases. Sem snapshot global atômico.

Todas as escritas exigem chave e dados sintéticos estritos. Limite de 300
estudos, eventos limitados pelo ciclo de estados. SQLite usa transação
imediata para revisão e idempotência. Nenhuma saída concede execução
operacional, liberação de máquina ou padrão operacional. Produção bloqueada.

## Verificação

Testes de cálculo, validação, isolamento, repetição, revisão, concorrência,
API, dashboard e relatório executivo. Smoke real via Uvicorn loopback com
SQLite descartável; CI existente em Linux e Windows. Verificação visual
manual ainda necessária. Não há medição de benefícios operacionais reais.
