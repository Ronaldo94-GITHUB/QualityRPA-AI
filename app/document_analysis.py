"""Deterministic advisory extraction; document text is untrusted data."""
import re
import unicodedata

def analyze_document(text: str) -> dict:
    if not isinstance(text, str) or not text.strip() or len(text) > 100000:
        raise ValueError("Invalid document text")
    normalized = "".join(c for c in unicodedata.normalize("NFD", text.lower()) if not unicodedata.combining(c))
    matches = []
    for kind, pattern in (
        ("nota_fiscal", r"\b(?:nota fiscal|danfe)\b"),
        ("ordem_servico", r"\bordem de servico\b"),
        ("relatorio", r"\brelatorio\b"),
    ):
        if re.search(pattern, normalized):
            matches.append(kind)
    kind = matches[0] if len(matches) == 1 else "revisao"
    fields = {}
    for name, pattern in (
        ("numero", r"(?im)^\s*(?:numero|número|nº)\s*[:#]\s*([0-9]{1,20})\s*$"),
        ("data", r"(?im)^\s*data\s*:\s*([0-9]{2}/[0-9]{2}/[0-9]{4})\s*$"),
        ("valor_informado", r"(?im)^\s*(?:valor total|total)\s*:\s*(?:R\$\s*)?([0-9.,]{1,30})\s*$"),
    ):
        found = re.findall(pattern, text)
        if len(found) == 1:
            fields[name] = found[0]
    return {"tipo": kind, "campos_candidatos": fields,
            "revisao_humana": True, "verificado": False,
            "acao_autorizada": False, "metodo": "regras_v1"}
