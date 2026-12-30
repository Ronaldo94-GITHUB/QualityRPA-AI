# IND34-C2-B1 — Revisão autenticada do inventário

Piloto offline sintético, sem endpoint, descarte, integração de produção ou operação financeira. O armazenamento de identidade/auditoria usa SQLite isolado com esquema 17 e domínio próprio. A leitura é uma dependência confiável configurada no servidor, não uma estrutura recebida de usuário.

- Analista com concessão explícita do módulo auditorias-qualidade solicita revisão; gestor diferente, com a mesma concessão e no mesmo tenant, inspeciona as referências candidatas e confirma o digest correspondente.
- A decisão exige confirmação explícita e TOTP novo, de uso único, com limitação de tentativas. O histórico é encadeado e autenticado, com checkpoint externo ao banco durante a execução.
- Digest amarra política versionada, data de corte UTC, inventário, decisões do planejador e versões de retenção por registro. Versão de retenção ausente é zero, só aceita com estado desconhecido. Mudanças de estado e retorno ao estado anterior são detectáveis quando o adaptador entrega versões monotônicas.
- Releitura antes de inspeção, decisão e observação; mudança do digest ou perda de acesso invalida o fluxo. Intenção expira em dez minutos; observação de aceite em até dois minutos, limitada também pela intenção.
- Todos os resultados declaram que descarte, exclusão automática e produção não estão autorizados. A aceitação evidencia revisão, não é um token de execução.

## Limites

O adaptador PostgreSQL real para este contrato ainda não foi implementado. Os testes B1 utilizam uma fonte sintética mutável em memória. A versão C2-A retorna o estado atual da retenção, mas não a versão de cada evento. C2-B2 deverá adicionar leitura real das versões e exercitar o fluxo com MFA e PostgreSQL descartável. Não há atomicidade entre leitura PostgreSQL e auditoria SQLite, garantia sobre referências externas nem autorização de destruição. Prazos são controles sintéticos de engenharia, não prazos legais. Não certifica conformidade LGPD.
