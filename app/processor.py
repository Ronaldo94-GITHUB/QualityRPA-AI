from datetime import datetime, timezone
from uuid import uuid4


def processar_ocorrencia(dados: dict) -> dict:
    protocolo = str(uuid4())[:8].upper()

    tipo = dados["tipo_ocorrencia"].strip()
    descricao = dados["descricao"].strip()

    assunto = f"[QualityRPA] Nova ocorrencia - {protocolo}"

    mensagem = (
        f"Nova ocorrencia de qualidade\n\n"
        f"Protocolo: {protocolo}\n"
        f"Solicitante: {dados['nome']}\n"
        f"Setor: {dados['setor']}\n"
        f"Tipo: {tipo}\n"
        f"Descricao: {descricao}\n\n"
        f"Mensagem gerada automaticamente pelo QualityRPA AI."
    )

    return {
        "protocolo": protocolo,
        "status": "processado",
        "destinatario": dados["email"],
        "assunto": assunto,
        "mensagem": mensagem,
        "data": datetime.now(timezone.utc).isoformat()
    }
