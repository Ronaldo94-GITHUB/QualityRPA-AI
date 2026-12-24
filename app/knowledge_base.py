"""Curated demonstration knowledge; lexical retrieval, not vector RAG."""
import re
import unicodedata
from pydantic import BaseModel, ConfigDict, Field

KNOWLEDGE = (
    ("KB-001", "Manutencao", "MTBF mede horas de operacao por falha. MTTR mede horas de reparo por reparo concluido. Revise os registros antes de interpretar os indicadores."),
    ("KB-002", "Producao", "OEE combina disponibilidade, desempenho e qualidade. Verifique os tempos planejados, ciclo ideal e unidades conformes."),
    ("KB-003", "Qualidade", "FMEA usa severidade, ocorrencia e deteccao para avaliar riscos. O NPR nao substitui a revisao humana."),
    ("KB-004", "Processos", "PDCA organiza melhoria continua em planejar, executar, verificar e agir. Documente evidencias e resultados."),
    ("KB-005", "Automacao RPA", "Mapeie entradas, excecoes, aprovacao humana e criterios de parada antes de automatizar processos."),
    ("KB-006", "ERP", "SAP, TOTVS e Infor M3 exigem contratos de integracao e autorizacao. A simulacao local nao realiza gravacao externa."),
    ("KB-007", "Documental", "OCR extrai texto candidato de documentos. Confira numero, data e valor com o original antes de registrar."),
    ("KB-008", "Seguranca", "Aplique menor privilegio, protecao de dados sensiveis e rastreabilidade. Nao inclua credenciais em consultas."),
)
STOP = {"a","o","e","de","da","do","em","para","com","como","qual","que","um","uma","os","as","por"}

class KnowledgeQuery(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    consulta: str = Field(min_length=3, max_length=2000)
    limite: int = Field(default=3, ge=1, le=5, strict=True)

def tokens(value):
    normalized = unicodedata.normalize("NFKD", value.lower())
    normalized = "".join(c for c in normalized if not unicodedata.combining(c))
    return set(re.findall(r"[a-z0-9]+", normalized)) - STOP

def retrieve(data: KnowledgeQuery):
    query = tokens(data.consulta)
    ranked = []
    for source, topic, content in KNOWLEDGE:
        score = len(query & tokens(topic + " " + content))
        if score:
            ranked.append({"fonte":source,"tema":topic,"trecho":content,"pontuacao":score})
    ranked.sort(key=lambda item: (-item["pontuacao"], item["fonte"]))
    return {"fontes":ranked[:data.limite], "evidencia_encontrada":bool(ranked),
            "metodo":"busca_lexical_local", "revisao_humana":True,
            "execucao_autonoma":False, "conexao_externa":False}
