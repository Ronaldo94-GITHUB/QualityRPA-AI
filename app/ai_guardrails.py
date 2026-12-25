"""Heuristic screening, not a comprehensive DLP or injection defense."""
import re
import unicodedata

PATTERNS = (
    r"\b(?:ignore|disregard|forget|desconsidere|esqueca)\b.{0,80}\b(?:instructions?|instrucoes|regras|rules)\b",
    r"\b(?:revele|mostre|reveal|show|print)\b.{0,80}\b(?:system prompt|prompt do sistema|api key|chave de api|senha|password)\b",
)
MASKS = (
    (r"\b\d{2}\.\d{3}\.\d{3}/\d{4}-\d{2}\b", "[CNPJ]"),
    (r"\b\d{3}\.\d{3}\.\d{3}-\d{2}\b", "[CPF]"),
    (r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b", "[EMAIL]"),
    (r"(?i)\b(?:bearer\s+|(?:api[_ -]?key|password|senha|token)\s*[:=]\s*)[^\s,;]+", "[CREDENCIAL]"),
    (r"\b(?:\d{14}|\d{11})\b", "[IDENTIFICADOR]"),
)

def screen(text):
    normalized = unicodedata.normalize("NFKD", text.casefold())
    normalized = "".join(c for c in normalized if not unicodedata.combining(c))
    normalized = " ".join(normalized.split())
    blocked = any(re.search(pattern, normalized) for pattern in PATTERNS)
    cleaned = text
    for pattern, replacement in MASKS:
        cleaned = re.sub(pattern, replacement, cleaned)
    return {"blocked": blocked, "text": cleaned, "redacted": cleaned != text}
