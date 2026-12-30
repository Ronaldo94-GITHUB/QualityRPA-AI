# IND34-C3-A — Reconciliação autenticada da auditoria de revisões

Escopo offline, dados sintéticos e cópia SQLite descartável. O leitor abre o banco somente para leitura, sem inicializar IdentityStore, autenticar sessões, executar operações ou modificar o arquivo. Verifica aplicação/esquema, cardinalidade, sequência, HMAC de cada evento, checkpoint esperado e prefixo histórico quando fornecido.

A evidência exporta identificador sintético da empresa e intenção, digest do inventário, sequência de solicitação/decisão e estado histórico. Não exporta nomes de operadores, credenciais, tokens, códigos MFA, conteúdo de documentos ou chaves. A comparação é autenticada por chave HMAC própria e tag esperada mantida independentemente do backup. O formato JSON é limitado e rejeita chaves duplicadas; decodificar não autentica.

| Cenário | Classificação |
|---|---|
| Solicitação e decisão já presentes no corte | Evidência histórica preservada |
| Solicitação existente no corte, decisão posterior | Decisão posterior ausente |
| Solicitação posterior ao corte | Solicitação posterior ausente |

Snapshot restaurado deve coincidir exatamente com o corte autenticado. Adulteração, remoção de evento, checkpoint incompatível, prefixo não correspondente, evidência ou chave incorretas bloqueiam a reconciliação. Nenhuma aprovação ou sessão é reativada, nenhuma operação é repetida e descarte permanece bloqueado.

## Testes e limites

Os testes criam duas empresas, contas MFA sintéticas, três solicitações e backup SQLite real em diretório temporário, com evidência JSON separada. Comparam o hash do arquivo antes/depois da leitura. O leitor verifica a cadeia de auditoria e a semântica das revisões, não a integridade completa das tabelas de identidade, sessões ou preferências. O backup é descartável e não é promovido a serviço. Não há armazenamento independente operacional de checkpoints/chaves, backup criptografado deste esquema ou reconciliação PostgreSQL conjunta nesta etapa. A custódia segregada das chaves e da tag esperada é requisito para o uso futuro; o teste simula essa custódia. C3-B deve incorporar backup criptografado e quarentena verificável, com reconciliação do inventário PostgreSQL, antes de qualquer proposta de operação.
