# IND31-B — CI do candidato comercial independente

Escopo: branch de preparação, somente regressão e dados sintéticos. Nenhuma implantação autorizada.

## Evidência anterior (IND30-D)

Run 52625884102, head 53cdfd69e0a7bc715a4d9756340b23116d95a839:
- Regressão Windows: 903 testes e 1098 subtestes aprovados, um aviso.
- Regressão Linux e PostgreSQL descartável RLS: jobs aprovados.
- Auditoria Windows: 32 dependências, zero achados; snapshot rastreado, zero achados.
- Histórico Git: um achado, revisão independente obrigatória. Origem: fixture histórica de identidade, regra generic-api-key. A classificação como falso positivo não está estabelecida.
- Conclusão do run: failure. Não reutilizar esta evidência como certificação do novo SHA.

## Correção

A branch security/qualityrpa-ind31a-prep não disparava o workflow anterior.
O workflow agora inclui essa branch em todos os controles específicos de segurança, incluindo auditoria Windows, regressão de contratos, SBOM e PostgreSQL RLS. O scanner mantém o bloqueio do histórico e a lista restrita de branches.
O avaliador exige a seleção explícita da nova referência (expected_ref=IND31_REF), preserva a referência anterior por padrão, e vincula os metadados da execução (head_sha, head_branch, event) à solicitação. O coletor ainda deve autenticar os dados, verificar a tentativa do run e obter evidências do mesmo SHA. Nenhum resultado libera staging ou produção.

## Próximos passos

1. Observar CI exato desta revisão; não dispensar scanner nem tratar achado como sintético sem prova.
2. Revisar o achado sem reproduzir valores; se houver exposição real, revogar/rotacionar pelo proprietário, avaliar impacto e definir tratamento com autorização. Não reescrever histórico automaticamente.
3. Reconciliar CI e evidências independentes. Somente então selecionar e desenhar o piloto sintético inicial de qualidade e não conformidades, sem liberar as rotas legadas.
