# IND21 — Central profissional QualityRPA AI V3.0

## Acesso e escopo

Na instância local existente, abra `http://127.0.0.1:8000/central`.
A página não substitui o dashboard industrial, não muda o contrato de nenhuma API
e não cria banco de dados. Os 28 painéis existentes ficam organizados em seis
áreas de negócio. Cada painel mantém suas próprias operações e tem um link
"Central de módulos" para retornar. O catálogo pode ser navegado sem chave.

1. Escolha uma área ou digite uma palavra (por exemplo, manutenção, OEE ou CAPA).
2. Abra o módulo desejado e use sua chave local onde solicitada.
3. Na central, informe a mesma chave local e selecione a data de referência.
   O equipamento é opcional e deve corresponder ao código sintético do
   histórico industrial (por exemplo, DEMO-M1).
4. Selecione **Consultar indicadores**. Para ver todos os indicadores e exportar
   relatório, acesse Gestão empresarial.
5. Use apenas dados sintéticos; não insira credenciais de clientes, dados
   pessoais, documentos reais ou informações financeiras reais.

A central usa exclusivamente GET /api/v3/gestao/resumo, já autenticado.
Não há persistência da chave no navegador pelo painel, nem APIs externas,
alterações de registros, integrações INNA ou autorização operacional.
Um erro de consulta ou mudança dos filtros remove os valores anteriores.
Uma fonte sem dados não é apresentada como zero. Zero é exibido somente quando
for um valor numérico retornado por uma fonte disponível. O OEE é específico
do equipamento indicado, nunca calculado sobre equipamentos misturados.
A data de referência compara prazos do estado atual; não representa uma
reconstrução histórica. A captura por fontes não é uma transação global.

## Critérios de homologação

- Inventário completo, sem duplicações e consistente com as rotas existentes.
- Link de retorno em todos os painéis; JavaScript original preservado.
- Consulta somente leitura, autenticada e sem criar arquivos de banco ausentes.
- Estados vazio, indisponível, chave inválida, erro de rede e cancelamento.
- Navegação por teclado, contraste, busca, filtros e layout responsivo.
- Regressão de todas as funções existentes e smoke HTTP em bancos descartáveis.

A central é uma camada de navegação e visualização; não foi realizado um
redesenho integral dos 28 painéis internos. Não confundir fonte disponível
com certificação de dados ou módulo apto para produção.

O teste de lógica da interface pode ser executado com
`node scripts/portal_frontend_smoke.js`. O teste opcional
`python scripts/portal_browser_smoke.py` requer Playwright e Chromium
já disponíveis, fora das dependências de execução da aplicação. Ele simula
respostas HTTP, verifica interações e o layout desktop/mobile; não substitui
o smoke HTTP real. A aprovação visual depende da execução em navegador.

## Preparação para demonstração comercial

Para a próxima homologação, valide a central e um roteiro demonstrativo
de produção, manutenção, qualidade, suprimentos e administrativo em um
ambiente isolado. Preserve a configuração e os bancos já existentes.
Antes de qualquer hospedagem pública, revise autenticação individual e
autorização por perfil/empresa, separação de dados, TLS, gestão segura de
segredos, backups e restauração, monitoramento, privacidade, limites de
uso e custos. Nenhum deploy, ativação de provedor externo ou ligação
com a INNA está autorizado nesta etapa.
