# IND31-A — contrato de homologação comercial (preparação)

Candidato QualityRPA-AI independente, sintético e local. Não há
autorização de abertura de staging, produção, conexão INNA, dados
reais, faturamento, ERP ou agentes externos. Nenhum dos gates anteriores
foi dispensado; o scanner histórico continua bloqueante.

## Inventário e fronteira

O inventário atual de app/rbac_policy.py classifica 28 módulos e 200
pares método/rota legados (108 GET, 91 POST, 1 DELETE). Sete módulos
consultivos e 21 módulos de fluxo têm políticas de piloto distintas.
Classificação não é autorização de rota. Os quatro modos de identidade
(pilot, mfa_pilot, rbac_pilot, zero_trust_pilot) continuam a negar as
200 rotas legadas, mesmo que a sessão sintética possa usar a API de
identidade/RBAC. Não há migração operacional multi-tenant dos módulos.

| Módulo | Rotas | Natureza piloto |
|---|---:|---|
| gestão empresarial | 3 | fluxo |
| custos industriais | 8 | fluxo |
| riscos | 10 | fluxo |
| sustentabilidade | 7 | fluxo |
| competências | 10 | fluxo |
| dashboard | 17 | fluxo |
| PCP | 9 | fluxo |
| PCM | 2 | fluxo |
| ativos | 8 | fluxo |
| ordens de serviço | 6 | fluxo |
| engenharia de processos | 8 | fluxo |
| não conformidades | 11 | fluxo |
| auditorias de qualidade | 11 | fluxo |
| lean | 6 | fluxo |
| projetos de melhoria | 8 | fluxo |
| materiais | 2 | fluxo |
| estoque | 5 | fluxo |
| compras | 10 | fluxo |
| logística | 10 | fluxo |
| processos administrativos | 11 | fluxo |
| comercial | 10 | fluxo |
| documentos | 4 | consultivo |
| ERP | 3 | consultivo |
| automação | 7 | consultivo |
| inteligência | 6 | consultivo |
| agentes | 2 | consultivo |
| orquestrador | 2 | consultivo |
| conhecimento | 4 | consultivo |

## Contrato executável

app/commercial_readiness.py deriva lista ordenada de métodos/rotas e
digest SHA-256 por módulo da classificação existente. Exige 238 controles
por módulo (6 comuns a todos, 1 adicional consultivo ou 3 adicionais de
fluxo) e 9 controles globais:

- Comuns: contrato de rotas (local sintético), isolamento, permissões,
  auditoria, ciclo de dados e operações limitadas (staging sintético).
- Consultivos: leitura exclusiva e nenhuma ação externa.
- Fluxos: transições, idempotência/conflitos e aprovação humana.
- Globais: CI reconciliado e avaliação independente, isolamento de
  staging, TLS, recuperação operacional, observabilidade e incidente,
  revisão de privacidade, controles de integração e aceite comercial.

Uma evidência por controle exige SHA candidato exato, status PASS,
escopo correto, indicação de dados sintéticos, hash do artefato e,
para módulo, nome e digest de rotas exatos. Falta, erro, divergência,
módulo/controle desconhecido e substituição de staging por teste local
bloqueiam. Mesmo evidência completa retorna HUMAN_REVIEW_REQUIRED;
staging e produção continuam BLOCKED. Não há execução de implantação,
nem autenticação de proveniência ou assinatura de recibos: um coletor
independente e responsável deve validar o artefato e o revisor.

## Validação local

24 testes específicos, incluindo 800 combinações de rota/método/modo
em teste ASGI do middleware real, usando downstream espião. Substitui
parâmetros de rota por identificador sintético. Verifica 404, ausência
de despacho ao negócio e no-store. Testa políticas consultivas para
seis funções (42 combinações) e validações do contrato de evidências.
Sem rede, identidade real ou banco de negócio; não é pentest de
infraestrutura, teste de função comercial ou prova de isolamento do
banco de todos os módulos. Recibos totalmente preenchidos nos testes
são fictícios e não representam controles homologados.

## Sequência recomendada (dependente de aprovação)

1. Concluir CI da IND30-D com reconciliação dos scanners e revisão
   independente do achado histórico.
2. Selecionar escopo inicial com foco em qualidade, não conformidades,
   auditorias, métodos e indicadores. Projetar migração segura da
   identidade e dados do módulo; não liberar o middleware legado.
3. Preparar staging isolado com somente dados sintéticos, TLS e
   identidade por usuário. Testar isolamento por rota e dados, RBAC,
   idempotência, auditoria, retenção, backup real e recuperação.
4. Expandir módulo a módulo, integrar ERP/agentes apenas após contrato,
   políticas de efeitos externos e revisão humana. Realizar avaliação
   independente e aceite de piloto comercial.

Nenhuma evidência operacional recebida nesta fase: 0/28 módulos
homologados para uso real; critérios definidos e barreira de piloto
verificada localmente. Produção bloqueada.
