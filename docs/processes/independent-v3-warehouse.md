# IND15 — Logística e Gestão de Armazéns

Implementação independente, demonstrativa, sem ERP, WMS de produção, INNA ou
IA externa. Configure `QUALITYRPA_WAREHOUSE_PATH` para um novo SQLite separado
dos demais arquivos de dados. Sem configuração, o ledger responde 503.
Identidade de esquema e colisões de caminhos/hard links verificadas.
O painel está em `/logistica`; utilize a chave de integração de teste já
configurada no runtime. Não use dados reais, PII ou credenciais de produção.

## Fluxo e regras

1. Endereço DEMO imutável com unidade única e capacidade declarada. Capacidade
   mede quantidade na unidade, não volume, peso físico, ou segurança do local.
2. Recebimento cria lote DEMO único com endereço, material, quantidade, data
   declarada, validade opcional e referência opcional a compra DEMO. Não há
   lançamento em compras ou estoque existente. O material mantém unidade
   única dentro da base logística.
3. Separação de pedido DEMO reserva quantidade integral em uma transação
   SQLite. FIFO usa ordem de recebimento e sequência de registro para empate;
   FEFO usa validade crescente, depois recebimento e sequência. FEFO exclui
   lotes sem validade. Ambos excluem lotes vencidos na data de referência ou
   recebidos depois dela. Validade é inclusiva (último dia válido declarado).
   Limite de 30 lotes por separação; saldo insuficiente dentro desse limite
   rejeita toda a reserva. Sem atendimento parcial.
4. Expedição simulada exige ator de código distinto do responsável pela
   separação; revalida data e vencimento. Reduz somente saldo e reserva do
   ledger logístico. Cancelamento pelo responsável libera reserva, sem
   reduzir saldo. Nenhuma das operações autoriza expedição real.
5. Contagem cíclica registra saldo físico **simulado atual**, quantidade
   declarada e diferença assinada; nunca ajusta saldo. Acurácia é a proporção
   de contagens exatamente coincidentes, não acurácia real por valor/volume.
6. Rastreabilidade consulta lote, separações/alocações, decisão terminal e
   histórico de contagens. Não há transferência/reendereçamento, ajustes,
   devolução ou leitura de código de barras nesta versão.

Datas são referências sintéticas, não reconstituições históricas; nenhuma
medição, capacidade física, validade ou identidade humana foi certificada.
Códigos de criação imutáveis: repetição retorna estado atual sem duplicar.
Decisão terminal usa ID de operação único, com recibo persistido e replay
exato; reuso com conteúdo diferente rejeita. Limites: 200 endereços, 500
lotes, 500 separações e 500 contagens. Sem remoção ou mutação de registros
anteriores fora das transições definidas.

## API autenticada

Prefixo `/api/v3/logistica`:

- POST `/enderecos`, `/recebimentos`, `/separacoes`, `/eventos`, `/contagens`.
- GET `/resumo`, `/rastrear?lote=DEMO-L1`,
  `/indicadores?data_referencia=2027-01-01`,
  `/contexto?material=DEMO-MAT&compra=DEMO-SC&ordem=DEMO-OP1`.

Contexto consulta estoque disponível, compra do material informado e demanda
bruta de material da ordem PCP, somente leitura de cada base existente.
Referências opcionais são declaradas e não autorizam recebimento ou
separação, não reconciliam saldos e não geram ordens, reservas ou ajustes
nos outros módulos. Sem leitura global atômica.

A Central Empresarial agrega a 14ª fonte independentemente (sem criar
banco) e sinaliza lotes vencidos ou contagens divergentes. Saldos por
unidade nunca são somados entre unidades heterogêneas. O painel mostra
ocupação, lotes, separações, expedições simuladas, contagens e contexto.

## Validação

Testes de limites, unidade, capacidade, ordenação FIFO/FEFO, exclusão por
data, repetição, concorrência, divergência sem ajuste, autenticação,
preservação de outras bases e leitura executiva. Smoke real Uvicorn em
loopback com dados descartáveis, CI Linux/Windows e auditoria existente.
Homologação visual e real permanecem pendentes. Produção bloqueada.
