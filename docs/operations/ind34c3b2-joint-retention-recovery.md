# IND34-C3-B2 — Recuperação pareada PostgreSQL e SQLite

Piloto sintético, dois clusters PostgreSQL locais descartáveis sem portas TCP e diretórios privados. O laboratório controla todos os escritores e captura um corte lógico quiescente: checkpoint da identidade, inventário versionado de ambos os tenants, backup SQLite AES-GCM e cópia fria PostgreSQL após parada. A cópia física PostgreSQL é **não criptografada**, temporária e estritamente sintética, com manifesto SHA-256 exato; não deve ser reutilizada em produção.

Uma evidência HMAC independente vincula o hash do recibo SQLite, a tag de evidência de auditoria, hash do manifesto PostgreSQL e fingerprints de políticas, revisões e retenções no corte e no ponto posterior. As quatro chaves (backup, auditoria, evidência e vínculo conjunto) devem ser distintas. A tag esperada é mantida fora do backup durante o teste.

O laboratório inspeciona uma aprovação MFA posterior ao corte e muda política, retenção (incluindo retorno ao estado anterior) e revisões da empresa A. A empresa B permanece inalterada. A recuperação autentica o par antes de iniciar PostgreSQL, verifica a cópia fria, desabilita logins escritores e confirma inexistência de chaves de assinatura ativas. Leitores isolados confirmam o inventário exato do corte. O backup SQLite é restaurado exclusivamente em quarentena temporária sem iniciar runtime. O relatório distingue divergências de política/retenção/revisões e solicitações/decisões ausentes após o corte.

## Limites

A quiescência é controlada pelo laboratório, não é uma transação distribuída, nem um mecanismo de bloqueio global para produção. As leituras dos tenants são sequenciais. O controle de logins é validado antes da leitura e a conta bootstrap continua disponível apenas no laboratório para verificação. Não há promoção ou replay, nem exclusão documental. Não há armazenamento externo operacional de tags/chaves, criptografia da cópia física PostgreSQL ou garantia de apagamento físico de temporários. O próximo gate é proteção criptográfica do backup PostgreSQL e ensaio de recuperação autenticado, incluindo falhas de pacote e custódia segregada.
