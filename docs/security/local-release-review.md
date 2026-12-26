# QualityRPA AI V2 — primeira rodada de auditoria local

Escopo: demonstração local, single-instance, somente dados sintéticos,
Uvicorn em 127.0.0.1, sem integração externa e sem promoção para produção.

## Controles e evidências

- Todas as rotas V2 exigem a chave de integração; o teste HTTP percorre as
  rotas registradas e verifica a ausência e o erro de credencial.
- O limite de corpo é 8 MiB, incluindo o contrato existente de OCR em
  base64. Requisições fragmentadas também são contadas. Cabeçalhos
  ambíguos de tamanho, Host e autenticação são rejeitados.
- Host permitido por padrão: localhost e 127.0.0.1. A lista de nomes
  exatos pode ser configurada com QUALITYRPA_ALLOWED_HOSTS; isso não
  autoriza abrir uma porta externa. O hostname testserver só entra pela
  configuração do processo de testes. A execução deve continuar no loopback.
- Respostas HTTP normais e erros tratados recebem no-store, nosniff,
  DENY e no-referrer. Os painéis usam CSP restritiva, mas ainda permitem
  scripts e estilos inline existentes. Erros de validação não repetem
  o corpo ou nomes de campos controlados pelo solicitante.
- Idempotência, concorrência, migração aditiva, backup e XLSX foram
  cobertos pela regressão Windows relatada no commit anterior, com
  367 testes aprovados. A nova rodada precisa de regressão própria.

## Limitações e gates

| Item | Estado / ação |
| --- | --- |
| API antiga POST /processar | Compatibilidade preservada. Não tem autenticação e somente formata uma resposta; não envia e-mail. Bloqueador de exposição pública. |
| Credenciais | Chave de integração compartilhada; não é identidade individual nem autorização por perfil. |
| Dados e armazenamento | SQLite local, sem alegação de criptografia em repouso ou segregação multi-tenant. Usar somente dados sintéticos. |
| IA local | Busca e regras, sem LLM externo; mascaramento e bloqueio heurísticos, não proteção DLP completa. |
| Disponibilidade | Limite de corpo e limitador da IA não equivalem a proteção global contra DoS ou controle de carga multitrabalhador. |
| Auditoria de dependências | Ainda não executada contra base de vulnerabilidades atual. pip check valida compatibilidade, não vulnerabilidades. |
| Registros/segredos | Revisão de histórico Git, permissões de arquivos e rotação de chaves pendentes antes de qualquer publicação. |
| Homologação visual | Excel XLSX nativo e revisão dos painéis no Windows pendentes. |
| Integrações | Copilot Studio, Power Automate, IA externa e INNA fora desta rodada. |
| Produção | BLOQUEADA. Requer autenticação/segregação apropriadas, infraestrutura, auditoria e autorização explícita. |

Este registro descreve controles locais, não constitui certificação
profissional nem atestado de ausência de vulnerabilidades.
