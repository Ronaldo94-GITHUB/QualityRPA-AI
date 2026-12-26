"""Read-only XLSX snapshot of the selected local simulation history."""
from collections import Counter
from datetime import datetime, timezone
from io import BytesIO
from zoneinfo import ZoneInfo

from openpyxl import Workbook
from openpyxl.chart import BarChart, Reference
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter

XLSX_MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
STATES = {"pending": "Pendente", "approved": "Aprovado", "rejected": "Rejeitado",
          "cancelled": "Cancelado", "expired": "Expirado"}
PRIORITIES = {"alta": "Alta", "critica": "Crítica", "revisao": "Revisão"}
DATE_FORMAT = "dd/mm/yyyy hh:mm:ss"


def _append(sheet, values):
    """Force strings to literal text, including strings starting with =, +, -, @."""
    sheet.append(values)
    for cell in sheet[sheet.max_row]:
        if isinstance(cell.value, str):
            cell.data_type = "s"


def _layout(sheet, widths, header_row=1):
    sheet.sheet_view.showGridLines = False
    sheet.freeze_panes = f"A{header_row+1}"
    for i, width in enumerate(widths, 1):
        sheet.column_dimensions[get_column_letter(i)].width = width
    for cell in sheet[header_row]:
        cell.fill = PatternFill("solid", fgColor="174B72")
        cell.font = Font(name="Calibri", bold=True, color="FFFFFF")
        cell.alignment = Alignment(vertical="center", wrap_text=True)
    sheet.row_dimensions[header_row].height = 30
    for i in range(header_row + 1, sheet.max_row + 1):
        for cell in sheet[i]:
            cell.font = Font(name="Calibri", size=11, color="183047")
            cell.alignment = Alignment(vertical="center", wrap_text=True)
            if i % 2 == 0:
                cell.fill = PatternFill("solid", fgColor="EEF3F8")


def _local_datetime(value, tz):
    if value is None:
        return None
    return datetime.fromtimestamp(value, timezone.utc).astimezone(tz).replace(tzinfo=None)


def history_xlsx(rows, *, status=None, priority=None, limit=100):
    """Use the same bounded row set for history and every reported indicator."""
    tz = ZoneInfo("America/Sao_Paulo")
    wb = Workbook()
    history = wb.active
    history.title = "Histórico"
    indicators = wb.create_sheet("Indicadores")
    summary = wb.create_sheet("Resumo gerencial")
    wb.active = 2
    wb.properties.title = "QualityRPA AI V2.0 | Histórico de automação"
    wb.properties.creator = "QualityRPA AI"

    _append(history, ["ID", "Prioridade", "Status", "Criação (Brasília)",
                      "Expiração (Brasília)", "Decisão (Brasília)"])
    for row in rows:
        _append(history, [
            row["id"], PRIORITIES.get(row["prioridade"], row["prioridade"]),
            STATES.get(row["status"], row["status"]),
            *[_local_datetime(row[k], tz) for k in ("criado_em", "expira_em", "decidido_em")],
        ])
    _layout(history, [36, 15, 17, 24, 24, 24])
    history.auto_filter.ref = f"A1:F{history.max_row}"
    for row in history.iter_rows(min_row=2, min_col=4, max_col=6, max_row=history.max_row):
        for cell in row:
            cell.number_format = DATE_FORMAT

    counts = Counter(row["status"] for row in rows)
    total = len(rows)
    approved, rejected, expired = (counts[k] for k in ("approved", "rejected", "expired"))
    eligible = approved + rejected + expired
    durations = [row["decidido_em"] - row["criado_em"] for row in rows
                 if row["decidido_em"] is not None]
    def ratio(n, d):
        return n / d if d else None

    _append(indicators, ["Status", "Quantidade", "Participação"])
    for key, label in STATES.items():
        _append(indicators, [label, counts[key], ratio(counts[key], total)])
    _append(indicators, ["Total", total, ratio(total, total)])
    _layout(indicators, [22, 16, 20])
    for row in range(2, 8):
        indicators.cell(row, 3).number_format = "0.0%"
    chart = BarChart()
    chart.type = "col"
    chart.title = "Distribuição por status"
    chart.y_axis.title = "Processos"
    chart.add_data(Reference(indicators, min_col=2, min_row=1, max_row=6), titles_from_data=True)
    chart.set_categories(Reference(indicators, min_col=1, min_row=2, max_row=6))
    chart.legend = None
    chart.height = 10
    chart.width = 21
    indicators.add_chart(chart, "E2")

    _append(summary, ["Indicador", "Valor"])
    for item in [
        ["Total exportado", total],
        ["Taxa de encerramento", ratio(total - counts["pending"], total)],
        ["Aprovação sobre o total", ratio(approved, total)],
        ["Taxa de expiração", ratio(expired, total)],
        ["SLA de revisão", ratio(approved + rejected, eligible)],
        ["Tempo médio de decisão (s)", sum(durations) / len(durations) if durations else None],
        ["Filtro de status", STATES.get(status, status) if status else "Todos"],
        ["Filtro de prioridade", PRIORITIES.get(priority, priority) if priority else "Todas"],
        ["Limite solicitado", limit],
        ["Escopo", "Somente registros exportados; não é o total global."],
        ["Modo", "Simulação local; nenhuma ação operacional autorizada."],
        ["Fuso horário", "America/Sao_Paulo (Brasília)"],
        ["Exportado em", datetime.now(tz).replace(tzinfo=None)],
        ["SLA", "Aprovações e rejeições / (aprovações + rejeições + expirações)."],
        ["Tempo médio", "Inclui decisões registradas, inclusive cancelamentos."],
        ["Observação", "Valores são uma fotografia da exportação. Campos vazios indicam ausência de dados."],
    ]:
        _append(summary, item)
    _layout(summary, [37, 86])
    for row in range(3, 7):
        summary.cell(row, 2).number_format = "0.0%"
    summary["B7"].number_format = "0.00"
    summary["B14"].number_format = DATE_FORMAT
    summary.row_dimensions[17].height = 32

    with BytesIO() as buffer:
        wb.save(buffer)
        return buffer.getvalue()
