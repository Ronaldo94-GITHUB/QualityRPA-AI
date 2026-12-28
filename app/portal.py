"""Navigation and presentation of the independent local demonstration."""
from html import escape
from pathlib import Path

# Only existing browser-facing module routes. No external URLs or user input.
GROUPS = (
    ("Gestão e estratégia", (
        ("/gestao-empresarial", "Gestão empresarial", "Indicadores executivos, metas e gargalos."),
        ("/custos-industriais", "Custos industriais", "Custos declarados, produtividade e retorno estimado."),
        ("/riscos", "Riscos e continuidade", "Matriz de riscos, mitigação e exercícios de continuidade."),
        ("/sustentabilidade", "Sustentabilidade", "Energia, água, resíduos e eficiência de recursos."),
        ("/competencias", "Competências e treinamentos", "Matriz de competências e planos de desenvolvimento."),
    )),
    ("Produção e manutenção", (
        ("/dashboard", "Dashboard industrial", "OEE, MTBF, MTTR, qualidade, Pareto e histórico."),
        ("/pcp", "Planejamento da produção (PCP)", "Turnos, ordens e prontidão de materiais."),
        ("/pcm", "Planejamento de manutenção (PCM)", "Programação preventiva e necessidades."),
        ("/ativos", "Equipamentos e ativos", "Cadastros, planos e conclusões preventivas."),
        ("/ordens-servico", "Ordens de serviço", "Solicitações, revisão e acompanhamento."),
        ("/engenharia-processos", "Engenharia de processos", "Mapeamento, capacidade e revisão de processos."),
    )),
    ("Qualidade e melhoria contínua", (
        ("/nao-conformidades", "Não conformidades e CAPA", "Investigação, ações corretivas e eficácia."),
        ("/auditorias-qualidade", "Auditorias e SGQ", "Revisões documentais e auditorias internas."),
        ("/lean", "Lean e Kaizen", "Estudos de fluxo, desperdícios e melhorias."),
        ("/projetos-melhoria", "Projetos de melhoria", "Planos, tarefas e metas revisadas."),
    )),
    ("Suprimentos e logística", (
        ("/materiais", "Planejamento de materiais", "Necessidades e simulação de disponibilidade."),
        ("/estoque", "Estoque e almoxarifado", "Materiais, reservas e movimentações simuladas."),
        ("/compras", "Compras e suprimentos", "Solicitações, fornecedores e cotações."),
        ("/logistica", "Logística e armazéns", "Lotes, separações, contagens e rastreabilidade."),
    )),
    ("Administrativo e comercial", (
        ("/processos-administrativos", "Processos administrativos", "Fluxos, solicitações e prazos."),
        ("/comercial", "Comercial e CRM", "Oportunidades, pedidos e atendimento."),
        ("/documentos", "Inteligência documental", "Análise documental demonstrativa."),
        ("/erp", "Integrações ERP", "Contratos e cenários locais de integração."),
    )),
    ("Automação e inteligência", (
        ("/automacao", "Automation Center", "Fluxos de revisão humana e histórico."),
        ("/inteligencia", "Intelligence Center", "Consultas locais, memória e auditoria."),
        ("/agentes", "Central de agentes", "Orientações por especialidade."),
        ("/orquestrador", "Orquestrador", "Fluxos consultivos por área."),
        ("/conhecimento", "Base de conhecimento", "Busca de evidências e recuperação híbrida."),
    )),
)
MODULE_PATHS = tuple(path for _, modules in GROUPS for path, _, _ in modules)
PORTAL_PATH = "/central"
_LINK = ('<a href="/central" style="display:inline-block;padding:6px 10px;'
         'border:1px solid #8ba6ba;border-radius:6px;background:#eaf3f8;'
         'color:#17324d;font-weight:600;text-decoration:underline;margin:4px 10px 4px 0">'
         'Central de módulos</a>')


def module_page(filename: str) -> str:
    """Add a consistent return link to trusted static module templates."""
    html = Path(__file__).with_name(filename).read_text(encoding="utf-8")
    # The industrial dashboard has a fixed sidebar: leave header height alone.
    if filename == "dashboard.html":
        marker = '<nav aria-label="Navegação industrial">'
    elif "<header>" in html:
        marker = "<header>"
    else:
        marker = "<main>"
    if marker not in html:
        raise ValueError("Missing module navigation insertion point")
    return html.replace(marker, marker + _LINK, 1)


def render_portal() -> str:
    sections = []
    for index, (group, modules) in enumerate(GROUPS, 1):
        cards = "".join(
            f'<a class="module" href="{escape(path)}"><h3>{escape(label)}</h3>'
            f'<p>{escape(description)}</p><span class="open">Abrir módulo →</span></a>'
            for path, label, description in modules
        )
        sections.append(f'<section class="module-group" data-group="g{index}" '
                        f'aria-labelledby="group-{index}"><h2 id="group-{index}">'
                        f'{escape(group)}</h2><div class="modules">{cards}</div></section>')
    template = Path(__file__).with_name("portal.html").read_text(encoding="utf-8")
    options = "".join(f'<option value="g{i}">{escape(group)}</option>'
                      for i, (group, _) in enumerate(GROUPS, 1))
    return (template.replace("@@MODULES@@", "\n".join(sections))
            .replace("@@OPTIONS@@", options).replace("@@COUNT@@", str(len(MODULE_PATHS))))
