import pytest
from pydantic import ValidationError
from app.quality_triage import TriageInput, classificar

@pytest.mark.parametrize("descricao,esperado", [
    ("Houve contaminação do produto", "critica"),
    ("Material fora da especificação", "alta"),
    ("Ocorrência ainda não investigada", "revisao"),
    ("Defeito com acidente registrado", "critica"),
])
def test_triagem(descricao, esperado):
    result = classificar(TriageInput(setor="Qualidade", tipo_ocorrencia="Registro", descricao=descricao))
    assert result.prioridade == esperado
    assert result.aprovacao_humana is True
    assert result.metodo == "regras_v1"

def test_rejeita_campos_extras():
    with pytest.raises(ValidationError):
        TriageInput(setor="Qualidade", tipo_ocorrencia="Registro", descricao="Teste valido", email="teste@example.com")

def test_rejeita_descricao_vazia():
    with pytest.raises(ValidationError):
        TriageInput(setor="Qualidade", tipo_ocorrencia="Registro", descricao=" ")
