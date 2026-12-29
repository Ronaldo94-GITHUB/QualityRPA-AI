# IND29-B — backup criptografado e ensaio de recuperação

Candidato offline e sintético do QualityRPA AI V3, schema SQLite 10
novo, domínio HMAC próprio. Preserva schemas 1–9. Sem migração,
ambiente hospedado, INNA, ERP, clientes reais, API HTTP, promoção ou
restauração sobre o banco original.

## Backup e custódia

- Snapshot consistente serializado na mesma transação SQLite que
  registra o evento de backup. Só é devolvido após commit e a verificação
  da cadeia. Exige journal DELETE e suporte SQLite serialize, limite
  piloto de 16 MiB, integrity_check, foreign_key_check, verificação
  de auditoria, preferências e autenticação dos ciphertexts do cofre.
- AES-256-GCM, chave-mestra de backup separada das chaves de MFA,
  auditoria e cofre. Chave derivada por HMAC com ID aleatório de 128 bits
  e nonce aleatório de 96 bits; AAD vincula formato, schema, ID, horário,
  tamanho e checkpoint. SHA-256 do ciphertext é verificado antes da
  decifragem. O recibo não contém chaves.
- Funções de serialização estrita do recibo, escrita exclusiva de
  snapshot.bin e receipt.json em diretório privado com ID aleatório,
  fsync dos arquivos, fsync do diretório em POSIX e releitura comparada
  ao conteúdo original. Nunca sobrescreve pacote existente. Pacote
  incompleto/corrompido não é carregado. Custódia do recibo/checkpoint
  independente do pacote ainda é responsabilidade do operador.
- Diretório absoluto, privado e confiável; verificação de dono/modo
  POSIX, arquivos regulares, leituras limitadas, recusa de links
  simbólicos diretos e nomes fora do formato. Não protege toda
  topologia de diretórios contra operador/filesystem malicioso e
  não valida ACL Windows. Nenhuma chave é escrita pelo módulo.

## Ensaio de recuperação

- Exige checkpoint mais recente, confiável e independente, exatamente
  igual ao recibo. Um snapshot anterior não pode ser escolhido
  automaticamente. Recibo meramente lido do pacote não é âncora de
  confiança. Adulteração, truncamento, chave errada ou divergência
  de integridade bloqueiam o ensaio.
- Decifra e materializa SQLite em diretório temporário exclusivo e
  privado. Verifica schema, cadeia, preferências, cofre, integridade
  e referências. Na cópia: revoga todas as sessões, incrementa a
  geração de identidades ativas e recriptografa registros do cofre
  com chave nova. Requer chave nunca utilizada na história do snapshot
  e, por responsabilidade do operador, ainda não usada em outro
  ambiente; não reativa chaves históricas.
- Compara fingerprints internos dos segredos sintéticos antes/depois
  da rotação; não devolve segredos, fingerprints, caminhos ou sessão.
  Verifica novamente banco, cofre, auditoria e zero sessões. Registra
  eventos de recuperação somente na cópia, devolve relatório agregado
  e destrói o diretório de ensaio. O original não é alterado pelo restore.
  Nunca retorna uma instância restaurada utilizável ou um destino de
  failover; ensaio não equivale a serviço operacional recuperado.
- Telemetria local: idade do backup, meta inicial piloto de 24 horas,
  checkpoint atual e tempo do ensaio. Meta de idade é informativa
  (não RPO/RTO certificado), não bloqueia ensaio exato mais antigo.
  Status do recibo sozinho não comprova recuperabilidade.

## Validação

`python -m unittest discover -s tests -p test_recovery_drill.py -v`
ou `python -m pytest tests/test_recovery_drill.py -q`.

Fixtures descartáveis com chaves geradas localmente e identidades
sintéticas. Abrangem backup de SQLite, persistência do pacote, releitura,
corrupção, adulteração do recibo, chaves erradas/reutilizadas,
checkpoint obsoleto, revogação de sessão, rotação do cofre,
limites, falha de auditoria, limpeza e preservação do original.

## Limitações e gates

A cadeia prova integridade dos eventos autenticados, não de todas as
tabelas operacionais contra adulteração anterior ao backup. A
autenticação AEAD protege o snapshot depois de criado. O arquivo
temporário contém dados sintéticos decifrados; apagar o diretório não
garante apagamento físico de páginas, SSD, swap, snapshots ou backups.
Chaves, recibos/checkpoints e cópias devem ter custódia independente,
controle de acesso e armazenamento redundante/imutável a serem
projetados. Não há agendamento, envio externo, monitoramento central,
política de retenção de pacotes, recuperação PostgreSQL/PITR, teste
em produção, SLA ou failover. A restauração de backup antigo para
serviço real exige reconciliação de exclusões, consentimentos,
revogações e eventos posteriores, além de revisão autorizada;
esta rotina apenas ensaia o último checkpoint em cópia descartável.
CI em Windows/Linux com dependências fixadas, scanner histórico,
auditoria externa e homologação integral continuam gates.
Produção bloqueada.
