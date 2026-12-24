"""Sparse lexical vectors; not neural semantic embeddings."""
from math import log, sqrt
from app.knowledge_base import KNOWLEDGE, KnowledgeQuery, tokens

DOCS = tuple(tokens(topic + " " + content) for _, topic, content in KNOWLEDGE)
VOCAB = frozenset().union(*DOCS)
IDF = {term: 1 + log((1 + len(DOCS)) / (1 + sum(term in doc for doc in DOCS))) for term in VOCAB}

def vector(terms):
    weights = {term: IDF[term] for term in terms if term in IDF}
    norm = sqrt(sum(v*v for v in weights.values()))
    return {term: v/norm for term,v in weights.items()} if norm else {}

INDEX = tuple(vector(doc) for doc in DOCS)

def retrieve_vectors(data: KnowledgeQuery):
    query = vector(tokens(data.consulta))
    results = []
    for (source, topic, content), doc in zip(KNOWLEDGE, INDEX):
        score = min(1.0, sum(weight * doc.get(term, 0.0) for term,weight in query.items()))
        if score > 0:
            results.append({"fonte":source,"tema":topic,"trecho":content,"similaridade":round(score,8)})
    results.sort(key=lambda item: (-item["similaridade"], item["fonte"]))
    return {"fontes":results[:data.limite], "evidencia_encontrada":bool(results),
            "metodo":"tfidf_binario_cosseno", "embeddings_neurais":False,
            "revisao_humana":True,"execucao_autonoma":False,"conexao_externa":False}
