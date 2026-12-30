# IND34-C3-B1 — Backup criptografado da identidade de revisão, em quarentena

Escopo sintético e offline. Cópia SQLite consistente por API de backup, limitada a 16 MiB e verificada contra o checkpoint independente antes de criptografar. A origem é aberta somente para leitura. A cópia temporária é validada com integrity_check e foreign_key_check, bem como a cadeia autenticada de auditoria das revisões.

AES-256-GCM protege a cópia completa com chave derivada por identificador aleatório, nonce de 96 bits e dados autenticados associados (versão, identificador, checkpoint e tamanho). Credenciais e sessões armazenadas no SQLite não são exportadas em claro. O bundle persistido contém somente ciphertext e recibo não secreto, com SHA-256 do ciphertext. A chave de backup, chave da auditoria e chave de evidência devem ser distintas. O recibo e a tag HMAC esperados devem ser mantidos fora do bundle, independentemente.

A escrita é exclusiva e sem sobreposição, com permissões privadas e sincronização de arquivos/diretório no Linux. Leitura recusa arquivos extras, parciais, permissões inadequadas e links simbólicos. Restauração não recebe caminho de destino do chamador: descriptografa em diretório privado descartável, roda verificação estrutural e reconciliação autenticada e remove a quarentena. Não instancia serviço de identidade, não retorna o SQLite em claro e não usa sessões restauradas. A verificação retorna somente classificação histórica e indicadores de bloqueio.

## Limites

A cópia em claro existe temporariamente na área privada de teste e a remoção lógica não garante apagamento físico em disco, swap ou snapshots do sistema. Não há custódia operacional externa (HSM/KMS), retenção de chaves real, agendamento ou promoção. O teste utiliza chaves sintéticas segregadas e não comprova independência física dos custodiante(s). A verificação estrutural SQLite não é certificação integral de todos os estados de negócio. A reconciliação conjunta com um backup PostgreSQL real será C3-B2, incluindo diferenças de política, retenção e inventário após o corte. Produção e descarte seguem bloqueados.
