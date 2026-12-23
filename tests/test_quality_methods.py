import pytest
from pydantic import ValidationError
from app.quality_methods import FMEAInput, calcular_fmea, Plano5W2H

@pytest.mark.parametrize("s,o,d,npr", [(1,1,1,1),(10,10,10,1000),(8,4,5,160)])
def test_fmea(s,o,d,npr):
    result = calcular_fmea(FMEAInput(severidade=s, ocorrencia=o, deteccao=d))
    assert result["npr"] == npr
    assert result["revisao_humana"] is True
    assert result["risco_aceito"] is False

@pytest.mark.parametrize("value", [0,11,True,"5",2.5])
def test_invalid_score(value):
    with pytest.raises(ValidationError):
        FMEAInput(severidade=value, ocorrencia=5, deteccao=5)

def test_plan():
    plan = Plano5W2H(o_que="Inspecionar", por_que="Investigar falha", onde="Linha teste",
                     quando="A definir", quem="Responsavel", como="Checklist", quanto="A estimar")
    assert len(plan.model_dump()) == 7

def test_incomplete_plan():
    with pytest.raises(ValidationError):
        Plano5W2H(o_que="Inspecionar")
