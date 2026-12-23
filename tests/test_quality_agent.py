import pytest
from app.quality_agent import analisar
from app.quality_triage import TriageInput

def data():
    return TriageInput(setor="Qualidade", tipo_ocorrencia="Registro",
                       descricao="Acidente registrado")

def test_local_agent():
    result = analisar(data())
    assert result.triagem.prioridade == "critica"
    assert result.aprovacao_humana is True
    assert result.execucao_autonoma is False
    assert result.fallback is False

def test_provider_receives_only_priority():
    class Provider:
        def suggest(self, priority):
            assert priority == "critica"
            return "Revisar evidencias"
    assert analisar(data(), Provider()).sugestao == "Revisar evidencias"

def test_provider_failure():
    class Provider:
        def suggest(self, priority):
            raise RuntimeError("Unavailable")
    result = analisar(data(), Provider())
    assert result.fallback is True
    assert result.triagem.prioridade == "critica"

@pytest.mark.parametrize("value", ["", " ", "x" * 1001, None])
def test_invalid_provider_output(value):
    class Provider:
        def suggest(self, priority):
            return value
    result = analisar(data(), Provider())
    assert result.fallback is True
    assert result.execucao_autonoma is False
    assert result.aprovacao_humana is True
