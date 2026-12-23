import pytest
from pydantic import ValidationError
from app.continuous_improvement import PDCA, EightD, Ishikawa, FiveWhys, resumo_investigacao

@pytest.mark.parametrize("record", [
    PDCA(planejar="Investigar falha"),
    EightD(d1_equipe="Equipe teste", d2_problema="Falha"),
    Ishikawa(problema="Falha", maquina=["Hipotese de desgaste"]),
    FiveWhys(problema="Falha", respostas=["Hipotese inicial"]),
])
def test_advisory(record):
    result = resumo_investigacao(record)
    assert result["revisao_humana"] is True
    assert result["causa_confirmada"] is False
    assert result["acao_autorizada"] is False

@pytest.mark.parametrize("model,data", [
    (PDCA, {"planejar":" "}),
    (EightD, {"d1_equipe":"Equipe"}),
    (Ishikawa, {"problema":"Falha","maquina":[" "]}),
    (FiveWhys, {"problema":"Falha","respostas":[]}),
    (FiveWhys, {"problema":"Falha","respostas":["Hipotese"]*21}),
    (PDCA, {"planejar":"Plano","acao_autorizada":True}),
])
def test_invalid_record(model,data):
    with pytest.raises(ValidationError):
        model(**data)

def test_independent_categories():
    first = Ishikawa(problema="A")
    second = Ishikawa(problema="B")
    first.maquina.append("Hipotese")
    assert second.maquina == []

def test_partial_pdca():
    assert PDCA(planejar="Plano").verificar is None
