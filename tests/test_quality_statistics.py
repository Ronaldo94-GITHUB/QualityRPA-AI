import pytest
from pydantic import ValidationError
from app.quality_statistics import DMAIC, pareto, process_statistics

def test_dmaic():
    assert DMAIC(definir="Reduzir defeitos").controlar is None

def test_dmaic_invalid():
    with pytest.raises(ValidationError):
        DMAIC(definir=" ")

def test_pareto():
    rows = pareto({"A":20,"B":80})
    assert rows[0]["categoria"] == "B"
    assert rows[0]["acumulado"] == 80
    assert rows[-1]["acumulado"] == 100

@pytest.mark.parametrize("counts", [{},{"A":0},{"A":-1},{"A":True},{"":1}])
def test_invalid_pareto(counts):
    with pytest.raises(ValueError):
        pareto(counts)

def test_statistics():
    result = process_statistics([9,10,11],7,13)
    assert result["media"] == 10
    assert result["mediana"] == 10
    assert result["desvio_amostral"] == 1
    assert result["cp_preliminar"] == 1
    assert result["cpk_preliminar"] == 1
    assert result["estabilidade_verificada"] is False

def test_constant_sample():
    assert process_statistics([10,10],7,13)["cp_preliminar"] is None

def test_off_center():
    assert process_statistics([11,12,13],7,13)["cpk_preliminar"] == pytest.approx(1/3)

@pytest.mark.parametrize("values,lsl,usl", [([1],0,2),([1,float("nan")],0,2),([1,True],0,2),([1,2],3,2),([1,2],0,float("inf"))])
def test_invalid_statistics(values,lsl,usl):
    with pytest.raises(ValueError):
        process_statistics(values,lsl,usl)
