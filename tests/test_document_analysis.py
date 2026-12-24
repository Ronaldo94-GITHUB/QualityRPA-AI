import pytest
from app.document_analysis import analyze_document

def test_invoice():
    result = analyze_document("NOTA FISCAL\nNúmero: 123\nData: 24/12/2026\nTotal: R$ 100,00")
    assert result["tipo"] == "nota_fiscal"
    assert result["campos_candidatos"]["numero"] == "123"
    assert result["campos_candidatos"]["valor_informado"] == "100,00"
    assert result["revisao_humana"] and not result["acao_autorizada"]

def test_service_order():
    assert analyze_document("ORDEM DE SERVIÇO")["tipo"] == "ordem_servico"

def test_ambiguous():
    assert analyze_document("Nota fiscal e relatório")["tipo"] == "revisao"

def test_duplicate_fields():
    assert "numero" not in analyze_document("Número: 1\nNúmero: 2")["campos_candidatos"]

@pytest.mark.parametrize("value", ["", " ", "x"*100001])
def test_invalid(value):
    with pytest.raises(ValueError):
        analyze_document(value)
