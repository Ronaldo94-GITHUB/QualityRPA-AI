# IND27-A — integridade da auditoria sintética

Candidato offline e independente do QualityRPA AI V3, iniciado a partir da
IND26 (eda262397fbf8a042fd6d293e129065604b3d0f5). Nenhuma alteração ao
banco anterior, API HTTP, ambiente hospedado, INNA ou rotina industrial.

## Controles

- Banco SQLite exclusivo, criado explicitamente; não adota banco existente.
- HMAC-SHA256 com chave dedicada aleatória de 32 bytes, domínio versionado,
  identificador da instância e encadeamento sequencial.
- Eventos fixos e identificadores DEMO; não há texto livre, dado real,
  endereço, payload, credencial, token ou consulta de IA no registro.
- Verifica sequência, conteúdo, vínculo de cada registro e checkpoint
  confiável fornecido pelo chamador. Retrocesso anterior ao checkpoint é
  recusado; um checkpoint antigo não consegue detectar exclusão posterior.
- Escritas serializadas por BEGIN IMMEDIATE, checkpoint exato obrigatório,
  verificação antes e depois da inserção e rollback em caso de falha.
- Limite de 10.000 eventos, sem descarte automático. Falha fechada no limite.
- Nenhuma dependência nova.

## Testes

Na raiz do repositório: 
`python -m unittest discover -s tests -p test_audit_integrity.py -v`
ou `python -m pytest tests/test_audit_integrity.py -q`.

Todos os casos usam diretórios descartáveis, chaves geradas no processo e
identificadores sintéticos. Testes cobrem persistência, adulteração, ordem,
exclusão, rollback, limite, concorrência, escopo e vínculo do checkpoint.

## Limites e custódia

Este piloto não é armazenamento WORM, assinatura digital, auditoria
imutável ou certificação. Um operador com a chave pode refazer a cadeia;
a chave deve ser separada do banco, das chaves MFA e do cofre IND26, com
custódia externa a ser validada. O executor não implementa custódia de
chaves, nem publicação durável de checkpoints. O chamador deve manter o
checkpoint mais recente em armazenamento independente e protegido, e
reconciliar falhas entre o commit do banco e a atualização do checkpoint.
Sem esse procedimento não há garantia contra restauração de snapshots.
Não recuperar automaticamente perdendo um checkpoint. Não escrever em
diretórios compartilhados, por rede ou acessíveis a terceiros. O banco não
é criptografado; o horário é local do ambiente, não certificado. Usar apenas
diretório privado confiável e dados sintéticos; permissões Windows e
custódia POSIX precisam ser testadas separadamente.

O custo de verificação é linear no número de eventos; este candidato não
atende cargas reais nem múltiplos processos distribuídos. O serviço de
identidade atual ainda não publica eventos nesse ledger. Integração
transacional, consulta autorizada por tenant, política de retenção,
rotação, checkpoint independente, backup/restore e observabilidade serão
gates futuros. Nenhum provedor habilitado. Produção bloqueada.
