# IND34-C3-B3 — Backup físico PostgreSQL criptografado

Laboratório sintético, cluster frio parado, diretório privado sem conexões externas. A opção --encrypted preserva o laboratório C3-B2 e executa um ensaio adicional com ambos os backups cifrados.

A cópia física PostgreSQL é serializada em memória com manifesto canônico e bytes de arquivos, sem arquivo tar, links, caminhos absolutos ou navegação de diretórios. Limites: 512 MiB de arquivos, 10.000 entradas, manifesto de até 4 MiB. O empacotador rejeita cluster em execução (postmaster.pid presente), links e arquivos não regulares. Tamanho e SHA-256 são verificados novamente antes de cifrar. AES-256-GCM com chave derivada por ID aleatório, nonce de 96 bits e dados associados vincula ID, manifesto e tamanho.

Persistência exclusiva do ciphertext e recibo; o recibo inclui digest do manifesto e do ciphertext. A tag HMAC do pacote integra o recibo PostgreSQL exato à evidência conjunta C3-B2. A chave de cifragem PostgreSQL e a chave de vínculo do pacote são distintas entre si e das quatro chaves do laboratório anterior. Recibos e tags esperados são retidos separadamente durante o teste.

Na restauração, a evidência conjunta é verificada antes da inicialização. Pacote, chave, recibo, autenticação AEAD, manifesto e caminhos são verificados antes de criar o diretório de quarentena. A cópia restaurada é validada byte a byte, com permissões privadas. Não há sobreposição nem inicialização pelo módulo de arquivo. O laboratório então inicia apenas o cluster descartável via socket privado, bloqueia logins escritores, reconcilia inventário e auditoria e remove os diretórios temporários. Nenhuma aprovação ou sessão é reativada.

## Limites

O teste não é backup de produção nem serviço de custódia externa. A ausência de postmaster.pid é verificação auxiliar, não prova independente de que um cluster arbitrário está parado; o laboratório chama stop e controla todos os processos. Permissões de arquivos são reconstruídas para o cluster sintético, não preservação integral de ACLs, tablespaces externos ou metadados de produção. Há plaintext temporário no cluster restaurado e em memória; remoção lógica não garante apagamento físico. O ensaio não é transação distribuída nem comprovação de conformidade jurídico-regulatória. A execução real deve aprovar antes de certificar a recuperação cifrada. Próximo gate: teste de falhas/retenção de pacotes e rotação/custódia segregada das chaves.
