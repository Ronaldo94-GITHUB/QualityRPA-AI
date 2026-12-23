"""Descriptive and preliminary process statistics; not process certification."""
from statistics import mean, median, stdev
from math import isfinite
from app.continuous_improvement import Record, Note

class DMAIC(Record):
    definir: Note
    medir: Note | None = None
    analisar: Note | None = None
    melhorar: Note | None = None
    controlar: Note | None = None

def pareto(counts: dict[str, int]) -> list[dict]:
    if not counts or len(counts) > 1000:
        raise ValueError("Invalid categories")
    if any(not isinstance(k,str) or not k.strip() or type(v) is not int or not 0 <= v <= 10**12 for k,v in counts.items()):
        raise ValueError("Invalid counts")
    total = sum(counts.values())
    if not total:
        raise ValueError("Zero total")
    cumulative = 0
    result = []
    for category, count in sorted(counts.items(), key=lambda item: (-item[1], item[0])):
        cumulative += count
        result.append({"categoria":category,"quantidade":count,
                       "percentual":100*count/total,"acumulado":100*cumulative/total})
    return result

def _number(value):
    return type(value) in (int,float) and abs(value) <= 10**100 and isfinite(value)

def process_statistics(values: list[float], lsl: float, usl: float) -> dict:
    if not 2 <= len(values) <= 100000 or not all(_number(v) for v in values):
        raise ValueError("Invalid sample")
    if not _number(lsl) or not _number(usl) or lsl >= usl:
        raise ValueError("Invalid specification limits")
    avg, sigma = mean(values), stdev(values)
    cp = cpk = None
    if sigma > 0:
        cp = (usl-lsl)/(6*sigma)
        cpk = min(usl-avg,avg-lsl)/(3*sigma)
        if not isfinite(cp) or not isfinite(cpk):
            raise ValueError("Nonfinite capability")
    return {"n":len(values),"media":avg,"mediana":median(values),
            "desvio_amostral":sigma,"cp_preliminar":cp,"cpk_preliminar":cpk,
            "limite_inferior_3s":avg-3*sigma,"limite_superior_3s":avg+3*sigma,
            "estabilidade_verificada":False,"revisao_humana":True}
