from app.knowledge_base import KnowledgeQuery, retrieve
from app.knowledge_vectors import retrieve_vectors

def retrieve_context(data: KnowledgeQuery):
    expanded = KnowledgeQuery(consulta=data.consulta, limite=5)
    merged = {}
    for method, result in (("lexical", retrieve(expanded)), ("vetorial", retrieve_vectors(expanded))):
        for rank, item in enumerate(result["fontes"], 1):
            entry = merged.setdefault(item["fonte"], {
                "fonte": item["fonte"], "tema": item["tema"], "trecho": item["trecho"],
                "pontuacao": 0.0, "metodos": []})
            entry["pontuacao"] += 1 / (60 + rank)
            entry["metodos"].append(method)
    ranked = sorted(merged.values(), key=lambda x: (-x["pontuacao"], x["fonte"]))
    return {"fontes": ranked[:data.limite], "evidencia_encontrada": bool(ranked),
            "metodo": "fusao_rank_local", "geracao_llm": False,
            "revisao_humana": True, "execucao_autonoma": False,
            "conexao_externa": False}
