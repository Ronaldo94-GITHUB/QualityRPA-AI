"""Exercise actual Uvicorn startup on loopback, with disposable synthetic data."""
import json
from io import BytesIO
import os
from pathlib import Path
import secrets
import socket
import subprocess
import sys
from tempfile import TemporaryDirectory
import time
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen
from uuid import uuid4

from openpyxl import load_workbook


def request(base, path, *, key=None, payload=None):
    headers = {"Accept": "*/*"}
    if key is not None:
        headers["X-API-Key"] = key
    data = None
    if payload is not None:
        headers["Content-Type"] = "application/json"
        data = json.dumps(payload).encode("utf-8")
    req = Request(base + path, data=data, headers=headers)
    try:
        with urlopen(req, timeout=5) as response:
            return response.status, dict(response.headers.items()), response.read()
    except HTTPError as exc:
        with exc:
            return exc.code, dict(exc.headers.items()), exc.read()


def verify(base, key):
    status, _, data = request(base, "/health")
    assert status == 200 and json.loads(data)["status"] == "online"
    # IND21: actual HTTP catalogue navigation and security headers.
    module_paths = ("/dashboard", "/automacao", "/inteligencia", "/conhecimento", "/materiais", "/estoque", "/pcm", "/ativos", "/ordens-servico", "/compras", "/nao-conformidades", "/auditorias-qualidade", "/processos-administrativos", "/gestao-empresarial", "/projetos-melhoria", "/engenharia-processos", "/pcp", "/lean", "/logistica", "/custos-industriais", "/comercial", "/riscos", "/sustentabilidade", "/competencias", "/documentos", "/erp", "/agentes", "/orquestrador")
    for path in ("/central", *module_paths):
        status, headers, body = request(base, path)
        headers = {k.lower(): v for k, v in headers.items()}
        assert status == 200 and headers.get("cache-control") == "no-store"
        assert "frame-ancestors 'none'" in headers.get("content-security-policy", "")
        if path == "/central":
            for module in module_paths:
                assert ('href="' + module + '"').encode() in body
        else:
            assert body.count(b'href="/central"') == 1
    payload = {
        "request_id": "ci-synthetic-1",
        "ttl_seconds": 60,
        "ocorrencia": {"setor": "Producao", "tipo_ocorrencia": "Defeito",
                       "descricao": "Defeito sintetico de teste"},
    }
    url = "/api/v2/automacao/processos"
    assert request(base, url, payload=payload)[0] == 401
    status, _, data = request(base, url, key=key, payload=payload)
    process = json.loads(data)
    assert status == 201 and process["status"] == "pending"
    assert not process["acao_autorizada"] and not process["execucao_autonoma"]
    status, _, data = request(base, url, key=key, payload=payload)
    assert status == 201 and json.loads(data)["id"] == process["id"]
    decision_url = url + "/" + process["id"] + "/decisao"
    status, _, data = request(base, decision_url, key=key, payload={"decisao": "approved"})
    assert status == 200 and json.loads(data)["status"] == "approved"
    status, headers, data = request(base, "/api/v2/automacao/historico/xlsx", key=key)
    assert status == 200
    assert {k.lower(): v for k, v in headers.items()}["content-type"] == (
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
    )
    with BytesIO(data) as stream:
        book = load_workbook(stream)
        assert book.sheetnames == ["Histórico", "Indicadores", "Resumo gerencial"]
        assert book["Histórico"].max_row == 2
        assert book["Histórico"]["C2"].value == "Aprovado"
        book.close()

    materials_url = "/api/v3/estoque/materiais"
    movements_url = "/api/v3/estoque/movimentos"
    item = {"codigo":"DEMO-SMOKE","unidade":"UN","estoque_minimo":3}
    assert request(base, materials_url, payload=item)[0] == 401
    status, _, data = request(base, materials_url, key=key, payload=item)
    assert status == 201 and json.loads(data)["material"]["estoque_fisico"] == 0
    event = {"operacao_id":uuid4().hex,"codigo":"DEMO-SMOKE","tipo":"entrada","quantidade":12}
    status, _, data = request(base, movements_url, key=key, payload=event)
    assert status == 201
    assert not json.loads(data)["acao_autorizada"]
    assert request(base, movements_url, key=key, payload=event)[2] == data
    event.update(operacao_id=uuid4().hex,tipo="reserva",quantidade=2)
    assert request(base, movements_url, key=key, payload=event)[0] == 201
    event.update(operacao_id=uuid4().hex,tipo="saida",quantidade=11)
    assert request(base, movements_url, key=key, payload=event)[0] == 409
    status, _, data = request(base, materials_url, key=key)
    assert status == 200 and json.loads(data)["materiais"][0]["disponivel"] == 10
    status, _, data = request(base, movements_url, key=key)
    assert status == 200 and len(json.loads(data)["movimentos"]) == 2

    pcm = {"data_referencia":"2026-12-27","horizonte_dias":7,"tarefas":[
        {"codigo":"DEMO-PM-1","equipamento":"DEMO-M1","tipo":"troca_filtro",
         "prioridade":"alta","vencimento":"2026-12-27","duracao_minutos":60,
         "materiais":[{"codigo":"DEMO-SMOKE","quantidade":6}]},
        {"codigo":"DEMO-PM-2","equipamento":"DEMO-M2","tipo":"troca_filtro",
         "prioridade":"normal","vencimento":"2026-12-28","duracao_minutos":60,
         "materiais":[{"codigo":"DEMO-SMOKE","quantidade":6}]}]}
    pcm_url="/api/v3/pcm/programar"
    assert request(base,pcm_url,payload=pcm)[0] == 401
    status,_,data=request(base,pcm_url,key=key,payload=pcm)
    result=json.loads(data)
    assert status == 200 and result["tarefas_com_pendencia"] == 1
    assert result["necessidades"][0]["falta_total"] == 2
    assert not result["reservas_reais_criadas"] and not result["acao_autorizada"]
    status,_,data=request(base,materials_url,key=key)
    assert status == 200 and json.loads(data)["materiais"][0]["disponivel"] == 10
    status,_,data=request(base,movements_url,key=key)
    assert status == 200 and len(json.loads(data)["movimentos"]) == 2

    assets_url="/api/v3/ativos"
    asset={"codigo":"DEMO-M1","categoria":"maquina","setor":"DEMO-PRODUCAO",
           "localizacao":"DEMO-LINHA-1","criticidade":"alta"}
    assert request(base,assets_url,payload=asset)[0] == 401
    assert request(base,assets_url,key=key,payload=asset)[0] == 201
    preventive={"codigo":"DEMO-PM-1","equipamento":"DEMO-M1","tipo":"troca_filtro",
        "periodicidade_dias":30,"primeiro_vencimento":"2026-12-27","duracao_minutos":60,
        "materiais":[{"codigo":"DEMO-SMOKE","quantidade":6}]}
    assert request(base,assets_url+"/planos",key=key,payload=preventive)[0] == 201
    schedule={"data_referencia":"2026-12-27","horizonte_dias":7}
    status,_,data=request(base,assets_url+"/programar",key=key,payload=schedule)
    result=json.loads(data)
    assert status == 200 and result["tarefas_no_escopo"] == 1
    assert result["necessidades"][0]["saldo_simulado"] == 4
    assert not result["reservas_reais_criadas"]
    completion={"operacao_id":uuid4().hex,"plano":"DEMO-PM-1",
                "vencimento_esperado":"2026-12-27","data_conclusao":"2026-12-28"}
    status,_,data=request(base,assets_url+"/conclusoes",key=key,payload=completion)
    assert status == 201 and json.loads(data)["conclusao"]["proximo_vencimento"] == "2027-01-27"
    assert request(base,assets_url+"/conclusoes",key=key,payload=completion)[2] == data
    assert request(base,assets_url+"/conclusoes",key=key,
                   payload={**completion,"operacao_id":uuid4().hex})[0] == 409
    status,_,data=request(base,assets_url+"/programar",key=key,payload=schedule)
    assert status == 200 and json.loads(data)["tarefas_no_escopo"] == 0
    status,_,data=request(base,materials_url,key=key)
    assert status == 200 and json.loads(data)["materiais"][0]["disponivel"] == 10
    status,_,data=request(base,movements_url,key=key)
    assert status == 200 and len(json.loads(data)["movimentos"]) == 2
    status,_,data=request(base,assets_url+"/conclusoes",key=key)
    assert status == 200 and len(json.loads(data)["conclusoes"]) == 1

    orders_url="/api/v3/os"
    order={"codigo":"DEMO-OS-P1","equipamento":"DEMO-M1","tipo":"preventiva",
           "plano":"DEMO-PM-1","ciclo":"2027-01-27"}
    assert request(base,orders_url,payload=order)[0] == 401
    status,_,data=request(base,orders_url,key=key,payload=order)
    assert status == 201 and json.loads(data)["ordem"]["status"] == "aberta"
    assert not json.loads(data)["execucao_operacional"]
    assert request(base,orders_url,key=key,payload={**order,"codigo":"DEMO-OS-P2"})[0] == 409
    status,_,data=request(base,orders_url+"/materiais",key=key)
    assert status == 200 and json.loads(data)["necessidades"][0]["saldo_simulado"] == 4
    event={"operacao_id":uuid4().hex,"codigo":"DEMO-OS-P1","estado_esperado":"aberta",
           "acao":"aprovar","responsavel_demo":"DEMO-REVISOR","confirma_simulacao":True}
    assert request(base,orders_url+"/transicoes",key=key,payload={**event,"acao":"concluir"})[0] == 409
    status,_,data=request(base,orders_url+"/transicoes",key=key,payload=event)
    assert status == 201 and json.loads(data)["evento"]["estado_novo"] == "aprovada"
    assert request(base,orders_url+"/transicoes",key=key,payload=event)[2] == data
    event.update(operacao_id=uuid4().hex,estado_esperado="aprovada",acao="iniciar")
    assert request(base,orders_url+"/transicoes",key=key,payload=event)[0] == 201
    event.update(operacao_id=uuid4().hex,estado_esperado="em_atendimento",acao="concluir")
    assert request(base,orders_url+"/transicoes",key=key,payload=event)[0] == 201
    status,_,data=request(base,orders_url+"?status=concluida",key=key)
    assert status == 200 and len(json.loads(data)["ordens"]) == 1
    status,_,data=request(base,orders_url+"/historico",key=key)
    assert status == 200 and len(json.loads(data)["eventos"]) == 3
    status,_,data=request(base,assets_url+"/planos",key=key)
    assert status == 200 and json.loads(data)["planos"][0]["proximo_vencimento"] == "2027-01-27"
    status,_,data=request(base,materials_url,key=key)
    assert status == 200 and json.loads(data)["materiais"][0]["disponivel"] == 10
    status,_,data=request(base,movements_url,key=key)
    assert status == 200 and len(json.loads(data)["movimentos"]) == 2


    # IND06: real loopback HTTP, with synthetic OS shortage and no stock mutation.
    purchase_url="/api/v3/compras"
    corrective={"codigo":"DEMO-OS-C1","equipamento":"DEMO-M1","tipo":"corretiva",
                "prazo":"2027-01-28","prioridade":"alta","duracao_minutos":60,
                "falha":"mecanica","materiais":[{"codigo":"DEMO-SMOKE","quantidade":12}]}
    assert request(base,orders_url,key=key,payload=corrective)[0] == 201
    stock_before=request(base,materials_url,key=key)[2]
    movements_before=request(base,movements_url,key=key)[2]
    orders_before=request(base,orders_url,key=key)[2]
    assert request(base,purchase_url)[0] == 401
    status,_,data=request(base,purchase_url+"/necessidades",key=key)
    assert status == 200 and json.loads(data)["necessidades"][0]["quantidade_sugerida"] == 2
    req={"codigo":"DEMO-SC-1","material":"DEMO-SMOKE","quantidade":2,"solicitante_demo":"DEMO-SOLICITANTE"}
    status,_,data=request(base,purchase_url,key=key,payload=req)
    assert status == 201 and json.loads(data)["solicitacao"]["status"] == "aberta"
    assert request(base,purchase_url,key=key,payload=req)[2] == data
    assert request(base,purchase_url,key=key,payload={**req,"codigo":"DEMO-SC-2"})[0] == 409
    decision={"operacao_id":uuid4().hex,"codigo":"DEMO-SC-1","estado_esperado":"aberta",
              "acao":"aprovar","responsavel_demo":"DEMO-REVISOR","confirma_simulacao":True,"fornecedor":"DEMO-FORN-1"}
    assert request(base,purchase_url+"/transicoes",key=key,payload=decision)[0] == 409
    for i in (1,2):
        supplier=f"DEMO-FORN-{i}"
        assert request(base,purchase_url+"/fornecedores",key=key,
                       payload={"codigo":supplier,"categoria":"geral"})[0] == 201
        assert request(base,purchase_url+"/cotacoes",key=key,payload={"solicitacao":"DEMO-SC-1",
            "fornecedor":supplier,"preco_unitario_centavos":100*i,"frete_centavos":50,"prazo_dias":3})[0] == 201
    status,_,data=request(base,purchase_url+"/cotacoes?codigo=DEMO-SC-1",key=key)
    assert status == 200 and json.loads(data)["cotacoes"][0]["total_centavos"] == 250
    status,_,data=request(base,purchase_url+"/transicoes",key=key,payload=decision)
    assert status == 201 and json.loads(data)["evento"]["estado_novo"] == "aprovada"
    assert request(base,purchase_url+"/transicoes",key=key,payload=decision)[2] == data
    receipt={**decision,"operacao_id":uuid4().hex,"estado_esperado":"aprovada","acao":"receber",
             "fornecedor":None,"quantidade_recebida":2}
    status,_,data=request(base,purchase_url+"/transicoes",key=key,payload=receipt)
    result=json.loads(data)
    assert status == 201 and result["evento"]["estado_novo"] == "recebida"
    assert all(not result[k] for k in ("compra_real","pagamento_real","movimentacao_estoque","acao_autorizada"))
    assert request(base,materials_url,key=key)[2] == stock_before
    assert request(base,movements_url,key=key)[2] == movements_before
    assert request(base,orders_url,key=key)[2] == orders_before


    # IND07: complete synthetic CAPA over real loopback HTTP.
    nc_url="/api/v3/nc"
    purchases_before=request(base,purchase_url,key=key)[2]
    stock_before=request(base,materials_url,key=key)[2]
    nc={"codigo":"DEMO-NC-1","setor":"DEMO-SETOR","processo":"DEMO-PROCESSO","origem":"producao",
        "severidade":"alta","ocorrencia_demo":"DEMO-DEFEITO","reportante_demo":"DEMO-REPORTANTE",
        "data_deteccao":"2026-12-27","prazo":"2027-01-31","amostra_inicial":100,"nao_conformes_inicial":10,"meta_ppm":20000}
    assert request(base,nc_url,payload=nc)[0] == 401
    status,_,data=request(base,nc_url,key=key,payload=nc)
    assert status == 201 and json.loads(data)["registro"]["status"] == "aberta"
    assert request(base,nc_url,key=key,payload=nc)[2] == data

    def common(who):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-NC-1","ciclo":1,"responsavel_demo":who,"confirma_simulacao":True}

    investigation={**common("DEMO-INVESTIGADOR"),"metodo":"ishikawa","categoria_causa":"metodo",
        "causa_demo":"DEMO-CAUSA","evidencia_demo":"DEMO-EVIDENCIA","referencias_demo":["DEMO-REF"],"data_investigacao":"2026-12-28"}
    status,_,data=request(base,nc_url+"/investigacoes",key=key,payload=investigation)
    assert status == 201 and json.loads(data)["evento"]["estado_novo"] == "plano_acao"
    assert request(base,nc_url+"/investigacoes",key=key,payload=investigation)[2] == data
    for kind in ("corretiva","preventiva"):
        plan={**common("DEMO-PLANEJADOR"),"acao_codigo":"DEMO-"+kind.upper(),"tipo":kind,
            "o_que_demo":"DEMO-OQUE","por_que_demo":"DEMO-PORQUE","onde_demo":"DEMO-ONDE","como_demo":"DEMO-COMO",
            "quem_demo":"DEMO-EXECUTOR","prazo":"2027-01-10","custo_estimado_centavos":0}
        assert request(base,nc_url+"/acoes",key=key,payload=plan)[0] == 201

    def review(action,expected,who,**extra):
        return request(base,nc_url+"/transicoes",key=key,payload={**common(who),"estado_esperado":expected,
            "acao":action,"evidencia_demo":"DEMO-DECISAO","data_decisao":"2026-12-28",**extra})

    assert review("aprovar_plano","plano_acao","DEMO-REVISOR")[0] == 201
    assert review("enviar_verificacao","em_execucao","DEMO-REVISOR")[0] == 409
    for kind in ("corretiva","preventiva"):
        completion={**common("DEMO-EXECUTOR"),"acao_codigo":"DEMO-"+kind.upper(),"evidencia_demo":"DEMO-ACAO-EVID",
                    "data_conclusao":"2026-12-28"}
        assert request(base,nc_url+"/acoes/conclusoes",key=key,payload=completion)[0] == 201
    assert review("enviar_verificacao","em_execucao","DEMO-REVISOR")[0] == 201
    assert review("verificar","verificacao","DEMO-EXECUTOR",amostra=100,nao_conformes=1)[0] == 409
    status,_,data=review("verificar","verificacao","DEMO-VERIFICADOR",amostra=100,nao_conformes=1)
    result=json.loads(data)
    assert status == 201 and result["evento"]["estado_novo"] == "encerrada"
    assert all(not result[k] for k in ("acao_autorizada","execucao_operacional","conformidade_certificada"))
    status,_,data=request(base,nc_url+"/ferramentas?codigo=DEMO-NC-1",key=key)
    assert status == 200 and len(json.loads(data)["planos_5w2h"]) == 2
    status,_,data=request(base,nc_url+"/indicadores?data_referencia=2027-02-01",key=key)
    assert status == 200 and json.loads(data)["verificacoes_eficazes"] == 1
    assert request(base,purchase_url,key=key)[2] == purchases_before
    assert request(base,materials_url,key=key)[2] == stock_before


    # IND08: document revision and 5S report review, with a read-only NC reference.
    sgq="/api/v3/sgq"
    nc_before=request(base,nc_url,key=key)[2]
    doc={"codigo":"DEMO-POP-1","revisao":1,"tipo":"pop","setor":"DEMO-SETOR","autor_demo":"DEMO-AUTOR",
         "referencia_conteudo_demo":"DEMO-CONT-1","data_elaboracao":"2026-12-28","confirma_simulacao":True}
    assert request(base,sgq+"/documentos",payload=doc)[0] == 401
    status,_,data=request(base,sgq+"/documentos",key=key,payload=doc)
    assert status == 201 and json.loads(data)["documento"]["status"] == "rascunho"
    decision={"operacao_id":uuid4().hex,"codigo":"DEMO-POP-1","revisao":1,"estado_esperado":"rascunho",
              "acao":"aprovar","revisor_demo":"DEMO-REVISOR","evidencia_demo":"DEMO-EVID","data_decisao":"2026-12-28","confirma_simulacao":True}
    status,_,data=request(base,sgq+"/documentos/decisoes",key=key,payload=decision)
    assert status == 201 and json.loads(data)["evento"]["estado_novo"] == "vigente"
    assert not json.loads(data)["documento_operacional_liberado"]
    assert request(base,sgq+"/documentos/decisoes",key=key,payload=decision)[2] == data
    audit={"codigo":"DEMO-AUD-1","tipo":"5s","setor":"DEMO-SETOR","auditor_demo":"DEMO-AUDITOR",
           "data_planejada":"2026-12-28","documento":"DEMO-POP-1","revisao_documento":1,"confirma_simulacao":True}
    status,_,data=request(base,sgq+"/auditorias",key=key,payload=audit)
    report=json.loads(data)["auditoria"]
    assert status == 201 and len(report["checklist"]) == 5
    assert request(base,sgq+"/documentos",key=key,payload={**doc,"revisao":2,"referencia_conteudo_demo":"DEMO-CONT-2"})[0] == 201
    assert request(base,sgq+"/documentos/decisoes",key=key,payload={**decision,"operacao_id":uuid4().hex,"revisao":2})[0] == 201
    status,_,data=request(base,sgq+"/auditorias/detalhes?codigo=DEMO-AUD-1",key=key)
    assert status == 200 and json.loads(data)["auditoria"]["referencia_documento_demo"] == "DEMO-CONT-1"
    findings=[{"item":c["item"],"resultado":"conforme" if i else "nao_conforme",
               "evidencia_demo":f"DEMO-EVID-{i}","nc_codigo":None if i else "DEMO-NC-1"}
              for i,c in enumerate(report["checklist"])]
    inspection={"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","auditor_demo":"DEMO-AUDITOR",
                "data_inspecao":"2026-12-28","itens":findings,"confirma_simulacao":True}
    status,_,data=request(base,sgq+"/auditorias/inspecoes",key=key,payload=inspection)
    assert status == 201 and json.loads(data)["evento"]["estado_novo"] == "em_revisao"
    review={"operacao_id":uuid4().hex,"codigo":"DEMO-AUD-1","estado_esperado":"em_revisao",
            "acao":"aprovar_relatorio","revisor_demo":"DEMO-REVISOR","evidencia_demo":"DEMO-RELATORIO",
            "data_decisao":"2026-12-28","confirma_simulacao":True}
    assert request(base,sgq+"/auditorias/decisoes",key=key,payload={**review,"revisor_demo":"DEMO-AUDITOR"})[0] == 409
    status,_,data=request(base,sgq+"/auditorias/decisoes",key=key,payload=review)
    result=json.loads(data)
    assert status == 201 and result["evento"]["estado_novo"] == "encerrada"
    assert all(not result[k] for k in ("conformidade_certificada","execucao_operacional","nc_alterada","documento_operacional_liberado"))
    status,_,data=request(base,sgq+"/indicadores?data_referencia=2026-12-29",key=key)
    assert status == 200 and json.loads(data)["conformidade_relatorios_encerrados"]["5s"]["conformidade_pct"] == 80
    assert request(base,nc_url,key=key)[2] == nc_before


    admin="/api/v3/administrativo"
    template={"codigo":"DEMO-PROC-1","setor":"DEMO-ADMIN","categoria":"administrativo",
              "prioridade":"normal","sla_dias":5,"confirma_simulacao":True,
              "tarefas":[{"codigo":"DEMO-T1","responsavel_demo":"DEMO-RESP","tipo":"conferencia","prazo_dias":2}]}
    assert request(base,admin+"/processos",payload=template)[0] == 401
    assert request(base,admin+"/processos",key=key,payload=template)[0] == 201
    status,_,data=request(base,admin+"/mapa?codigo=DEMO-PROC-1",key=key)
    assert status == 200 and json.loads(data)["mapa"]["tipo"] == "bpmn_simplificada"
    service_request={"codigo":"DEMO-SOL-1","processo":"DEMO-PROC-1","solicitante_demo":"DEMO-SOLICITANTE",
                     "data_abertura":"2026-12-27","confirma_simulacao":True}
    assert request(base,admin+"/solicitacoes",key=key,payload=service_request)[0] == 201
    def admin_change(action,expected,actor,task=None):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-SOL-1","acao":action,"estado_esperado":expected,
                "ator_demo":actor,"evidencia_demo":"DEMO-EVID","data_evento":"2026-12-28",
                "tarefa":task,"confirma_simulacao":True}
    assert request(base,admin+"/transicoes",key=key,payload=admin_change("aprovar","aberta","DEMO-RESP"))[0] == 409
    approval=admin_change("aprovar","aberta","DEMO-APROVADOR")
    status,_,data=request(base,admin+"/transicoes",key=key,payload=approval)
    assert status == 201 and request(base,admin+"/transicoes",key=key,payload=approval)[2] == data
    assert request(base,admin+"/transicoes",key=key,payload=admin_change("concluir_tarefa","em_execucao","DEMO-RESP","DEMO-T1"))[0] == 201
    status,_,data=request(base,admin+"/transicoes",key=key,payload=admin_change("aprovar_final","em_revisao","DEMO-REVISOR"))
    result=json.loads(data)
    assert status == 201 and result["evento"]["estado_novo"] == "concluida"
    assert all(not result[k] for k in ("execucao_operacional","automacao_disparada","acao_autorizada","identidades_verificadas"))
    status,_,data=request(base,admin+"/indicadores?data_referencia=2026-12-28",key=key)
    assert status == 200 and json.loads(data)["sla_pct"] == 100
    status,_,data=request(base,admin+"/automacao?codigo=DEMO-SOL-1&workflow_id="+process["id"],key=key)
    assert status == 200 and json.loads(data)["referencia"]["status"] == "approved"
    assert not json.loads(data)["associacao_verificada"]
    assert request(base,url+"/"+process["id"],key=key)[0] == 200


    # Synthetic PDCA project with 5W2H tasks and explicit final review.
    projects="/api/v3/projetos"
    project={"codigo":"DEMO-PROJ-1","setor":"DEMO-QUALIDADE","responsavel_demo":"DEMO-GESTOR",
             "objetivo_demo":"DEMO-OBJ","prioridade":"normal","metodo":"pdca","data_inicio":"2026-12-27",
             "prazo":"2027-01-10","indicador":"tempo_minutos","baseline":100,"meta":80,
             "confirma_simulacao":True}
    assert request(base,projects,payload=project)[0] == 401
    assert request(base,projects,key=key,payload=project)[0] == 201
    phases=("planejar","executar","verificar","agir")
    for i,phase in enumerate(phases,1):
        task={"projeto":"DEMO-PROJ-1","codigo":f"DEMO-T{i}","fase":phase,
              "o_que_demo":"DEMO-OQUE","por_que_demo":"DEMO-PORQUE","onde_demo":"DEMO-ONDE",
              "responsavel_demo":"DEMO-RESP","como_demo":"DEMO-COMO","prazo":"2027-01-05",
              "custo_estimado_centavos":100,"confirma_simulacao":True}
        assert request(base,projects+"/tarefas",key=key,payload=task)[0] == 201
    def project_event(action,state,phase,actor="DEMO-GESTOR",**extra):
        return {"operacao_id":uuid4().hex,"projeto":"DEMO-PROJ-1","acao":action,
                "estado_esperado":state,"fase_esperada":phase,"ator_demo":actor,"evidencia_demo":"DEMO-EVID",
                "data_evento":"2026-12-28","confirma_simulacao":True,**extra}
    first=project_event("iniciar_projeto","planejado","planejar")
    status,_,data=request(base,projects+"/transicoes",key=key,payload=first)
    assert status == 201 and request(base,projects+"/transicoes",key=key,payload=first)[2] == data
    assert request(base,projects+"/transicoes",key=key,payload=project_event("avancar_fase","em_execucao","planejar"))[0] == 409
    for i,phase in enumerate(phases,1):
        for action,expected in (("iniciar_tarefa","a_fazer"),("concluir_tarefa","em_andamento")):
            change=project_event(action,"em_execucao",phase,"DEMO-RESP",tarefa=f"DEMO-T{i}",estado_tarefa_esperado=expected)
            assert request(base,projects+"/transicoes",key=key,payload=change)[0] == 201
        if i<4:
            assert request(base,projects+"/transicoes",key=key,payload=project_event("avancar_fase","em_execucao",phase))[0] == 201
    assert request(base,projects+"/transicoes",key=key,payload=project_event("enviar_revisao","em_execucao","agir",medicao=75))[0] == 201
    assert request(base,projects+"/transicoes",key=key,payload=project_event("aprovar","em_revisao","agir","DEMO-RESP"))[0] == 409
    status,_,data=request(base,projects+"/transicoes",key=key,payload=project_event("aprovar","em_revisao","agir","DEMO-REVISOR"))
    result=json.loads(data)
    assert status==201 and result["evento"]["estado_novo"]=="concluido"
    assert not result["ganho_financeiro_real"] and not result["execucao_operacional"]
    status,_,data=request(base,projects+"/detalhes?codigo=DEMO-PROJ-1",key=key)
    assert status==200 and json.loads(data)["projeto"]["resultado"]["ganho_direcional"]==25

    # IND12: synthetic serial-flow VSM preview, immutable revision and segregated review.
    engineering="/api/v3/engenharia-processos"
    def stage(code,cycle,wait):
        return {"codigo":code,"responsavel_demo":"DEMO-OPERADOR","ciclo_seg":cycle,
                "espera_seg":wait,"postos_paralelos":1,"agrega_valor":True}
    mapping={"codigo":"DEMO-MAPA","revisao":1,"setor":"DEMO-PROD","responsavel_demo":"DEMO-GESTOR",
             "sipoc":{"fornecedores":["DEMO-FORN"],"entradas":["DEMO-MAT"],
                      "saidas":["DEMO-PRODUTO"],"clientes":["DEMO-CLIENTE"]},
             "tempo_liquido_turno_seg":28800,"demanda_turno":240,
             "as_is":[stage("DEMO-CORTE",150,240),stage("DEMO-MONTAGEM",100,60)],
             "to_be":[stage("DEMO-CORTE",110,60),stage("DEMO-MONTAGEM",90,30)],"confirma_simulacao":True}
    assert request(base,engineering+"/simular",payload=mapping)[0]==401
    status,_,data=request(base,engineering+"/simular",key=key,payload=mapping)
    comparison=json.loads(data)["analise"]
    assert status==200 and comparison["reducao_lead_time_seg"]==260
    assert comparison["as_is"]["capacidade_teorica_turno_un"]==192
    assert comparison["to_be"]["capacidade_teorica_turno_un"]==261
    assert request(base,engineering,key=key,payload=mapping)[0]==201
    def map_event(action,state,actor):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-MAPA","revisao":1,
                "estado_esperado":state,"acao":action,"ator_demo":actor,
                "evidencia_demo":"DEMO-EVID","confirma_simulacao":True}
    submit=map_event("enviar_revisao","rascunho","DEMO-GESTOR")
    status,_,data=request(base,engineering+"/decisoes",key=key,payload=submit)
    assert status==201 and request(base,engineering+"/decisoes",key=key,payload=submit)[2]==data
    assert request(base,engineering+"/decisoes",key=key,payload=map_event("aprovar","em_revisao","DEMO-OPERADOR"))[0]==409
    status,_,data=request(base,engineering+"/decisoes",key=key,payload=map_event("aprovar","em_revisao","DEMO-REV"))
    result=json.loads(data)
    assert status==201 and result["evento"]["estado_novo"]=="aprovado"
    assert not result["execucao_operacional"] and not result["identidades_verificadas"]
    status,_,data=request(base,engineering+"/detalhes?codigo=DEMO-MAPA&revisao=1",key=key)
    assert status==200 and json.loads(data)["mapa"]["analise"]==comparison

    # IND13: finite shift capacity, synthetic order lifecycle and read-only source checks.
    pcp="/api/v3/pcp"
    shift={"codigo":"DEMO-TURNO1","equipamento":"DEMO-M1","data":"2026-12-28",
           "inicio_minuto":480,"fim_minuto":960,"paradas_minutos":60,"confirma_simulacao":True}
    assert request(base,pcp+"/turnos",payload=shift)[0]==401
    status,_,data=request(base,pcp+"/turnos",key=key,payload=shift)
    assert status==201 and json.loads(data)["turno"]["capacidade_seg"]==25200
    assert request(base,pcp+"/turnos",key=key,payload={**shift,"codigo":"DEMO-TURNO2"})[0]==409
    order={"codigo":"DEMO-OP1","turno":"DEMO-TURNO1","produto":"DEMO-PROD",
           "responsavel_demo":"DEMO-OPERADOR","prioridade":"normal","prazo":"2026-12-28",
           "demanda":100,"ciclo_seg":180,"setup_seg":600,
           "materiais":[{"codigo":"DEMO-SMOKE","unidade":"UN","quantidade_por_unidade":1}],"confirma_simulacao":True}
    assert request(base,pcp+"/ordens",key=key,payload=order)[0]==201
    assert request(base,pcp+"/ordens",key=key,payload={**order,"codigo":"DEMO-OP2"})[0]==409
    pcp_stock_before=request(base,materials_url,key=key)[2]
    status,_,data=request(base,pcp+"/prontidao?codigo=DEMO-TURNO1",key=key)
    result=json.loads(data)
    assert status==200 and result["materiais"]["status"]=="disponivel"
    assert result["materiais"]["dados"][0]["situacao"]=="deficit"
    assert result["manutencao"]["dados"]["equipamento_cadastrado"]
    assert not result["estoque_movimentado"] and not result["maquina_liberada"]
    def order_event(action,state,actor,**extra):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-OP1","estado_esperado":state,
                "acao":action,"ator_demo":actor,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True,**extra}
    assert request(base,pcp+"/eventos",key=key,payload=order_event("aprovar","planejada","DEMO-OPERADOR"))[0]==409
    approval=order_event("aprovar","planejada","DEMO-REV")
    status,_,data=request(base,pcp+"/eventos",key=key,payload=approval)
    assert status==201 and request(base,pcp+"/eventos",key=key,payload=approval)[2]==data
    assert request(base,pcp+"/eventos",key=key,payload=order_event("iniciar","aprovada_simulacao","DEMO-OPERADOR"))[0]==201
    status,_,data=request(base,pcp+"/eventos",key=key,payload=order_event("concluir","em_simulacao","DEMO-OPERADOR",total_declarado=98,conformes_declarados=96))
    assert status==201 and json.loads(data)["evento"]["resultado"]["refugo"]==2
    assert request(base,materials_url,key=key)[2]==pcp_stock_before
    status,_,data=request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)
    assert status==200 and json.loads(data)["resumo"]["saldo_capacidade_seg"]==6600

    # Lean studies remain synthetic, separately reviewed, without stock movement.
    lean="/api/v3/lean"
    common={"confirma_simulacao":True,"processo":"DEMO-P1","responsavel_demo":"DEMO-RESP","prazo":"2026-12-28"}
    kaizen={**common,"codigo":"DEMO-LEAN1","tipo":"kaizen","desperdicio":"espera","unidade":"segundos",
            "linha_base":100,"meta":80,"direcao":"reduzir"}
    assert request(base,lean+"/estudos",payload=kaizen)[0]==401
    assert request(base,lean+"/estudos",key=key,payload=kaizen)[0]==201
    kanban={**common,"codigo":"DEMO-LEAN2","tipo":"kanban","demanda_un_h":60,"reposicao_min":30,
            "seguranca_pct":20,"capacidade_contentor":10}
    status,_,data=request(base,lean+"/estudos",key=key,payload=kanban)
    assert status==201 and json.loads(data)["estudo"]["analise"]["cartoes_teoricos"]==4
    def lean_event(action,state,actor,**kwargs):
        return {"confirma_simulacao":True,"codigo":"DEMO-LEAN1","operacao_id":uuid4().hex,"acao":action,
                "estado_esperado":state,"ator_demo":actor,"evidencia_demo":"DEMO-EV",**kwargs}
    submission=lean_event("submeter","rascunho","DEMO-RESP",resultado_declarado=75)
    status,_,data=request(base,lean+"/eventos",key=key,payload=submission)
    assert status==201 and request(base,lean+"/eventos",key=key,payload=submission)[2]==data
    assert request(base,lean+"/eventos",key=key,payload=lean_event("aprovar","em_revisao","DEMO-RESP"))[0]==409
    status,_,data=request(base,lean+"/eventos",key=key,payload=lean_event("aprovar","em_revisao","DEMO-REV"))
    result=json.loads(data)
    assert status==201 and result["evento"]["meta_atingida"] and not result["acao_autorizada"]
    assert not result["maquina_liberada"] and not result["estoque_movimentado"] and not result["padrao_operacional_autorizado"]
    assert request(base,materials_url,key=key)[2]==pcp_stock_before
    status,_,data=request(base,lean+"/detalhes?codigo=DEMO-LEAN1",key=key)
    assert status==200 and len(json.loads(data)["eventos"])==2

    # Warehouse: separate synthetic receipts, FEFO reservations, expeditions and counts.
    warehouse="/api/v3/logistica"
    production_before=request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]
    loc={"codigo":"DEMO-A1","unidade":"UN","capacidade":100,"confirma_simulacao":True}
    assert request(base,warehouse+"/enderecos",payload=loc)[0]==401
    assert request(base,warehouse+"/enderecos",key=key,payload=loc)[0]==201
    lot={"codigo":"DEMO-LOTE1","material":"DEMO-SMOKE","endereco":"DEMO-A1","unidade":"UN","quantidade":30,
         "data_recebimento":"2026-12-26","validade":"2027-02-01","compra_demo":"DEMO-SC-1",
         "responsavel_demo":"DEMO-RECEB","confirma_simulacao":True}
    assert request(base,warehouse+"/recebimentos",key=key,payload=lot)[0]==201
    assert request(base,warehouse+"/recebimentos",key=key,payload={**lot,"codigo":"DEMO-LOTE2","validade":"2027-01-15"})[0]==201
    pick={"codigo":"DEMO-PICK1","material":"DEMO-SMOKE","unidade":"UN","quantidade":40,
          "politica":"FEFO","data_referencia":"2026-12-29","ordem_pcp_demo":"DEMO-OP1",
          "responsavel_demo":"DEMO-PICK","confirma_simulacao":True}
    status,_,data=request(base,warehouse+"/separacoes",key=key,payload=pick)
    assert status==201 and json.loads(data)["separacao"]["alocacoes"][0]["lote"]=="DEMO-LOTE2"
    assert request(base,warehouse+"/separacoes",key=key,payload={**pick,"codigo":"DEMO-PICK2","quantidade":21})[0]==409
    decision={"codigo":"DEMO-PICK1","operacao_id":uuid4().hex,"estado_esperado":"separado","acao":"expedir",
              "data_referencia":"2026-12-29","ator_demo":"DEMO-REV","evidencia_demo":"DEMO-EVID","confirma_simulacao":True}
    assert request(base,warehouse+"/eventos",key=key,payload={**decision,"ator_demo":"DEMO-PICK"})[0]==409
    status,_,data=request(base,warehouse+"/eventos",key=key,payload=decision)
    assert status==201 and request(base,warehouse+"/eventos",key=key,payload=decision)[2]==data
    assert not json.loads(data)["estoque_externo_movimentado"] and not json.loads(data)["expedicao_real"]
    count={"codigo":"DEMO-CONT1","lote":"DEMO-LOTE1","quantidade_contada":19,"data_referencia":"2026-12-29",
           "responsavel_demo":"DEMO-CONT","evidencia_demo":"DEMO-EVID","confirma_simulacao":True}
    status,_,data=request(base,warehouse+"/contagens",key=key,payload=count)
    assert status==201 and json.loads(data)["contagem"]["divergencia"]==-1
    status,_,data=request(base,warehouse+"/rastrear?lote=DEMO-LOTE1",key=key)
    assert status==200 and json.loads(data)["lote"]["saldo"]==20 and len(json.loads(data)["eventos"])==1
    status,_,data=request(base,warehouse+"/contexto?material=DEMO-SMOKE&compra=DEMO-SC-1&ordem=DEMO-OP1",key=key)
    ctx=json.loads(data)
    assert status==200 and ctx["estoque"]["dados"]["encontrado"]
    assert ctx["compras"]["dados"]["situacao"]=="recebida" and ctx["pcp"]["dados"]["demanda_bruta"]==100
    assert request(base,materials_url,key=key)[2]==pcp_stock_before
    assert request(base,purchase_url,key=key)[2]==purchases_before
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before

    # IND16: synthetic costs, declared independent review and read-only PCP context.
    costs="/api/v3/custos"
    center={"codigo":"DEMO-CC1","categoria":"geral","confirma_simulacao":True}
    assert request(base,costs+"/centros",payload=center)[0]==401
    assert request(base,costs+"/centros",key=key,payload=center)[0]==201
    cost_common={"centro":"DEMO-CC1","responsavel_demo":"DEMO-RESP",
                 "data_referencia":"2026-12-28","prazo_revisao":"2026-12-29","confirma_simulacao":True}
    estimate={**cost_common,"tipo":"producao","codigo":"DEMO-COST1","referencia_demo":"DEMO-OP1",
              "unidades_totais":100,"unidades_conformes":95,"maquina_min":120,
              "taxa_maquina_centavos_h":10000,"materiais_centavos":50000,
              "mao_obra_centavos":20000,"indiretos_centavos":10000}
    status,_,data=request(base,costs+"/estudos",key=key,payload=estimate)
    result=json.loads(data)
    assert status==201 and result["estudo"]["analise"]["custo_total_estimado_centavos"]==100000
    assert result["estudo"]["analise"]["custo_por_unidade_conforme_centavos"]==1053
    assert not result["acao_autorizada"] and not result["lancamento_financeiro"]
    status,_,data=request(base,costs+"/contexto?tipo=producao&codigo=DEMO-OP1",key=key)
    result=json.loads(data)
    ctx=result["referencia"]["dados"]
    assert status==200 and ctx["demanda"]==100 and ctx["total_declarado"]==98 and ctx["conformes_declarados"]==96
    assert not result["custos_importados"]
    roi={**cost_common,"tipo":"roi","codigo":"DEMO-ROI1","referencia_demo":"DEMO-LEAN1",
         "investimento_centavos":1000000,"custo_mensal_atual_centavos":400000,
         "custo_mensal_proposto_centavos":250000,"horizonte_meses":12}
    status,_,data=request(base,costs+"/estudos",key=key,payload=roi)
    assert status==201 and json.loads(data)["estudo"]["analise"]["roi_simples_pct"]==80
    def cost_event(action,state,actor):
        return {"operacao_id":uuid4().hex,"codigo":"DEMO-ROI1","estado_esperado":state,
                "acao":action,"ator_demo":actor,"evidencia_demo":"DEMO-EVID","confirma_simulacao":True}
    assert request(base,costs+"/eventos",key=key,payload=cost_event("submeter","rascunho","DEMO-RESP"))[0]==201
    assert request(base,costs+"/eventos",key=key,payload=cost_event("aprovar","em_revisao","DEMO-RESP"))[0]==409
    e=cost_event("aprovar","em_revisao","DEMO-REV")
    status,_,data=request(base,costs+"/eventos",key=key,payload=e)
    assert status==201 and request(base,costs+"/eventos",key=key,payload=e)[2]==data
    result=json.loads(data)
    assert result["evento"]["estado_novo"]=="revisado"
    assert not result["ganho_financeiro_verificado"] and not result["pagamento_real"]
    assert not result["estimativa_contabil_certificada"] and not result["identidades_verificadas"]
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before
    assert request(base,materials_url,key=key)[2]==pcp_stock_before

    # IND17: synthetic commercial pipeline, request approval and after-sales SLA.
    crm="/api/v3/comercial"
    client={"codigo":"DEMO-CLIENTE1","segmento":"industria","porte":"medio","confirma_simulacao":True}
    assert request(base,crm+"/clientes",payload=client)[0]==401
    assert request(base,crm+"/clientes",key=key,payload=client)[0]==201
    crm_common={"responsavel_demo":"DEMO-RESP","data_abertura":"2026-12-28","prazo":"2026-12-30","confirma_simulacao":True}
    offer={**crm_common,"codigo":"DEMO-O1","cliente":"DEMO-CLIENTE1","produto_demo":"DEMO-PROD",
           "quantidade":100,"valor_estimado_centavos":100000,"origem":"indicacao"}
    assert request(base,crm+"/oportunidades",key=key,payload=offer)[0]==201
    order_request={**crm_common,"codigo":"DEMO-P1","oportunidade":"DEMO-O1","ordem_pcp_demo":"DEMO-OP1",
                   "separacao_demo":"DEMO-PICK1"}
    assert request(base,crm+"/pedidos",key=key,payload=order_request)[0]==409
    def crm_event(kind,code,action,state,actor="DEMO-RESP"):
        return {"tipo":kind,"codigo":code,"operacao_id":uuid4().hex,"acao":action,
                "estado_esperado":state,"ator_demo":actor,"evidencia_demo":"DEMO-EVID",
                "data_evento":"2026-12-28","confirma_simulacao":True}
    for phase in ("prospeccao","qualificacao","proposta"):
        assert request(base,crm+"/eventos",key=key,payload=crm_event("oportunidade","DEMO-O1","avancar",phase))[0]==201
    assert request(base,crm+"/eventos",key=key,payload=crm_event("oportunidade","DEMO-O1","ganhar","negociacao"))[0]==409
    assert request(base,crm+"/eventos",key=key,payload=crm_event("oportunidade","DEMO-O1","ganhar","negociacao","DEMO-REV"))[0]==201
    status,_,data=request(base,crm+"/pedidos",key=key,payload=order_request)
    assert status==201 and json.loads(data)["pedido"]["quantidade"]==100
    e=crm_event("pedido","DEMO-P1","aprovar","solicitado","DEMO-REV")
    status,_,data=request(base,crm+"/eventos",key=key,payload=e)
    assert status==201 and request(base,crm+"/eventos",key=key,payload=e)[2]==data
    result=json.loads(data)
    for flag in ("venda_real","pedido_externo_criado","faturamento_real","cobranca_real","mensagem_enviada","estoque_movimentado","acao_autorizada"):
        assert not result[flag]
    ticket={**crm_common,"codigo":"DEMO-A1","cliente":"DEMO-CLIENTE1","pedido":"DEMO-P1","categoria":"suporte","prioridade":"normal"}
    assert request(base,crm+"/atendimentos",key=key,payload=ticket)[0]==201
    for action,state,actor in (("iniciar","aberto","DEMO-RESP"),("resolver","em_atendimento","DEMO-RESP"),("encerrar","em_revisao","DEMO-REV")):
        assert request(base,crm+"/eventos",key=key,payload=crm_event("atendimento","DEMO-A1",action,state,actor))[0]==201
    status,_,data=request(base,crm+"/indicadores?data_referencia=2026-12-30",key=key)
    result=json.loads(data)
    assert status==200 and result["crm_conversao_pct"]==100 and result["crm_sla_pct"]==100
    warehouse_before=request(base,warehouse+"/rastrear?lote=DEMO-LOTE1",key=key)[2]
    status,_,data=request(base,crm+"/contexto?ordem=DEMO-OP1&separacao=DEMO-PICK1",key=key)
    result=json.loads(data)
    assert status==200 and result["pcp"]["dados"]["conformes_declarados"]==96
    assert result["logistica"]["dados"]["situacao"]=="expedido" and not result["entrega_confirmada"]
    assert request(base,warehouse+"/rastrear?lote=DEMO-LOTE1",key=key)[2]==warehouse_before
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before
    assert request(base,materials_url,key=key)[2]==pcp_stock_before

    # IND18: residual risk only after reviewed mitigation; declared continuity exercise.
    risks="/api/v3/riscos"
    common_risk={"responsavel_demo":"DEMO-RESP","data_abertura":"2026-12-28","prazo":"2026-12-30","confirma_simulacao":True}
    record={**common_risk,"codigo":"DEMO-R1","categoria":"operacional","processo_demo":"DEMO-PROC",
            "probabilidade":4,"impacto":5}
    assert request(base,risks+"/registros",payload=record)[0]==401
    status,_,data=request(base,risks+"/registros",key=key,payload=record)
    assert status==201 and json.loads(data)["risco"]["inerente"]["pontuacao"]==20
    mitigation={**common_risk,"codigo":"DEMO-MIT1","risco":"DEMO-R1","estrategia":"reduzir","controle_demo":"DEMO-CTRL"}
    assert request(base,risks+"/mitigacoes",key=key,payload=mitigation)[0]==201
    def risk_event(kind,code,action,state,actor="DEMO-RESP",**extra):
        return {"tipo":kind,"codigo":code,"operacao_id":uuid4().hex,"acao":action,
                "estado_esperado":state,"ator_demo":actor,"evidencia_demo":"DEMO-EVID",
                "data_evento":"2026-12-28","confirma_simulacao":True,**extra}
    assert request(base,risks+"/eventos",key=key,payload=risk_event("risco","DEMO-R1","iniciar","identificado"))[0]==201
    e=risk_event("risco","DEMO-R1","submeter","em_tratamento",probabilidade_residual=2,impacto_residual=3)
    assert request(base,risks+"/eventos",key=key,payload=e)[0]==409
    for action,state,actor in (("iniciar","planejado","DEMO-RESP"),("submeter","em_simulacao","DEMO-RESP"),("aprovar","em_revisao","DEMO-REV")):
        assert request(base,risks+"/eventos",key=key,payload=risk_event("mitigacao","DEMO-MIT1",action,state,actor))[0]==201
    assert request(base,risks+"/eventos",key=key,payload=e)[0]==201
    status,_,data=request(base,risks+"/indicadores?data_referencia=2026-12-30",key=key)
    assert status==200 and json.loads(data)["matriz_p4_i5"]==1
    assert request(base,risks+"/eventos",key=key,payload=risk_event("risco","DEMO-R1","aprovar","em_revisao"))[0]==409
    e=risk_event("risco","DEMO-R1","aprovar","em_revisao","DEMO-REV")
    status,_,data=request(base,risks+"/eventos",key=key,payload=e)
    assert status==201 and request(base,risks+"/eventos",key=key,payload=e)[2]==data
    assert json.loads(data)["evento"]["residual_revisado"]["pontuacao"]==6
    incident={**common_risk,"codigo":"DEMO-INC1","risco":"DEMO-R1","categoria":"falha_processo","impacto_declarado":4}
    assert request(base,risks+"/incidentes",key=key,payload=incident)[0]==201
    for action,state,actor in (("iniciar","aberto","DEMO-RESP"),("submeter","em_analise","DEMO-RESP"),("aprovar","em_revisao","DEMO-REV")):
        assert request(base,risks+"/eventos",key=key,payload=risk_event("incidente","DEMO-INC1",action,state,actor))[0]==201
    plan={**common_risk,"codigo":"DEMO-CONT1","risco":"DEMO-R1","cenario_demo":"DEMO-CEN","procedimento_demo":"DEMO-PROC",
          "rto_objetivo_min":120,"rpo_objetivo_min":30}
    assert request(base,risks+"/continuidade",key=key,payload=plan)[0]==201
    assert request(base,risks+"/eventos",key=key,payload=risk_event("continuidade","DEMO-CONT1","iniciar","planejado"))[0]==201
    assert request(base,risks+"/eventos",key=key,payload=risk_event("continuidade","DEMO-CONT1","submeter","em_simulacao",rto_exercicio_min=90,rpo_exercicio_min=20))[0]==201
    status,_,data=request(base,risks+"/eventos",key=key,payload=risk_event("continuidade","DEMO-CONT1","aprovar","em_revisao","DEMO-REV"))
    result=json.loads(data)
    assert status==201 and result["evento"]["exercicio_revisado"]["metas_atingidas"]
    for flag in ("acao_autorizada","risco_real_certificado","controle_verificado","contingencia_acionada","restauracao_real_executada","incidente_real_encerrado"):
        assert not result[flag]
    status,_,data=request(base,risks+"/indicadores?data_referencia=2026-12-30",key=key)
    result=json.loads(data)
    assert status==200 and result["matriz_p2_i3"]==1 and result["continuidade_metas_pct"]==100
    status,_,data=request(base,risks+"/contexto?tipo=producao&codigo=DEMO-OP1",key=key)
    assert status==200 and json.loads(data)["referencia"]["dados"]["conformes_declarados"]==96
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before
    assert request(base,materials_url,key=key)[2]==pcp_stock_before

    # IND19: resource efficiency, comparable declared periods and review.
    resources="/api/v3/sustentabilidade"
    study={"codigo":"DEMO-REC1","setor_demo":"DEMO-PRODUCAO","equipamento_demo":"DEMO-M1","produto_demo":"DEMO-P1",
           "responsavel_demo":"DEMO-RESP","inicio":"2026-12-20","fim":"2026-12-22","prazo_revisao":"2026-12-27",
           "energia_wh":800000,"agua_l":8000,"residuos_g":50000,"residuos_valorizados_g":30000,"unidades":100,
           "inicio_base":"2026-12-10","fim_base":"2026-12-12","energia_base_wh":1000000,"agua_base_l":10000,
           "residuos_base_g":60000,"unidades_base":100,"meta_energia_pct":15,"meta_agua_pct":20,"meta_residuos_pct":20,
           "fator_energia_gco2e_kwh":100,"fonte_fator_demo":"DEMO-FATOR","tarifa_energia_centavos_kwh":80,
           "tarifa_agua_centavos_m3":300,"confirma_simulacao":True}
    assert request(base,resources+"/estudos",payload=study)[0]==401
    status,_,data=request(base,resources+"/estudos",key=key,payload=study)
    result=json.loads(data)
    assert status==201 and result["estudo"]["analise"]["energia_intensidade"]==8
    assert result["estudo"]["analise"]["emissoes_energia_estimadas_kgco2e"]==80
    assert result["estudo"]["analise"]["residuos_meta_atingida"] is False
    for flag in ("acao_autorizada","inventario_emissoes_certificado","medicao_real_verificada","conformidade_ambiental_certificada","equipamento_controlado"):
        assert not result[flag]
    assert request(base,resources+"/estudos",key=key,payload={**study,"energia_wh":1})[0]==409
    def resource_event(action,state,actor="DEMO-RESP"):
        return {"codigo":"DEMO-REC1","operacao_id":uuid4().hex,"acao":action,"estado_esperado":state,
                "ator_demo":actor,"evidencia_demo":"DEMO-EVID","data_evento":"2026-12-23","confirma_simulacao":True}
    assert request(base,resources+"/eventos",key=key,payload=resource_event("submeter","rascunho"))[0]==201
    assert request(base,resources+"/eventos",key=key,payload=resource_event("aprovar","em_revisao"))[0]==409
    e=resource_event("aprovar","em_revisao","DEMO-REV")
    status,_,data=request(base,resources+"/eventos",key=key,payload=e)
    assert status==201 and request(base,resources+"/eventos",key=key,payload=e)[2]==data
    status,_,data=request(base,resources+"/indicadores?data_referencia=2026-12-29",key=key)
    assert status==200 and json.loads(data)["recursos_metas_atingidas"]==2
    status,_,data=request(base,resources+"/contexto?tipo=producao&codigo=DEMO-OP1",key=key)
    assert status==200 and json.loads(data)["referencia"]["dados"]["conformes_declarados"]==96
    status,_,data=request(base,resources+"/contexto?tipo=custos&codigo=DEMO-COST1",key=key)
    assert status==200 and json.loads(data)["referencia"]["dados"]["tipo"]=="producao"
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before

    # IND20: synthetic skills matrix and training review; no operating clearance.
    skills="/api/v3/competencias"
    role={"codigo":"DEMO-F1","area":"producao","requisitos":[
          {"competencia":"DEMO-H1","nivel_requerido":3,"exige_validade":False},
          {"competencia":"DEMO-H2","nivel_requerido":3,"exige_validade":True}],"confirma_simulacao":True}
    assert request(base,skills+"/funcoes",payload=role)[0]==401
    assert request(base,skills+"/funcoes",key=key,payload=role)[0]==201
    assessment={"codigo":"DEMO-AV1","funcao":"DEMO-F1","perfil_demo":"DEMO-PERFIL1","responsavel_demo":"DEMO-RESP",
                "data_referencia":"2026-12-20","prazo":"2026-12-25","confirma_simulacao":True,"observacoes":[
                {"competencia":"DEMO-H1","nivel_declarado":3,"evidencia_demo":"DEMO-E1"},
                {"competencia":"DEMO-H2","nivel_declarado":1,"evidencia_demo":"DEMO-E2","validade_ate":"2026-12-24"}]}
    status,_,data=request(base,skills+"/avaliacoes",key=key,payload=assessment)
    result=json.loads(data)
    assert status==201 and result["avaliacao"]["status"]=="rascunho"
    for flag in ("acao_autorizada","qualificacao_real_certificada","treinamento_real_verificado","decisao_trabalhista","autorizacao_operacional"):
        assert not result[flag]
    def skill_event(kind,code,action,state,actor="DEMO-RESP",**extra):
        return {"tipo":kind,"codigo":code,"operacao_id":uuid4().hex,"acao":action,"estado_esperado":state,
                "ator_demo":actor,"evidencia_demo":"DEMO-EVID","data_evento":"2026-12-22","confirma_simulacao":True,**extra}
    assert request(base,skills+"/eventos",key=key,payload=skill_event("avaliacao","DEMO-AV1","submeter","rascunho"))[0]==201
    assert request(base,skills+"/eventos",key=key,payload=skill_event("avaliacao","DEMO-AV1","aprovar","em_revisao"))[0]==409
    e=skill_event("avaliacao","DEMO-AV1","aprovar","em_revisao","DEMO-REV")
    status,_,data=request(base,skills+"/eventos",key=key,payload=e)
    assert status==201 and request(base,skills+"/eventos",key=key,payload=e)[2]==data
    status,_,data=request(base,skills+"/matriz?codigo=DEMO-AV1&data_referencia=2026-12-27",key=key)
    assert status==200 and json.loads(data)["matriz"][1]["situacao"]=="vencida"
    av_before=request(base,skills+"/detalhes?tipo=avaliacao&codigo=DEMO-AV1",key=key)[2]
    training={"codigo":"DEMO-PL1","avaliacao":"DEMO-AV1","competencia":"DEMO-H2","treinamento_demo":"DEMO-CURSO",
              "modalidade":"curso","minutos_planejados":120,"data_referencia":"2026-12-26","prazo":"2026-12-30",
              "responsavel_demo":"DEMO-RESP","confirma_simulacao":True}
    assert request(base,skills+"/planos",key=key,payload=training)[0]==201
    assert request(base,skills+"/eventos",key=key,payload=skill_event("plano","DEMO-PL1","submeter","planejado",
                   data_evento="2026-12-27",minutos_declarados=90))[0]==201
    assert request(base,skills+"/eventos",key=key,payload=skill_event("plano","DEMO-PL1","aprovar","em_revisao","DEMO-REV",
                   data_evento="2026-12-27"))[0]==201
    assert request(base,skills+"/detalhes?tipo=avaliacao&codigo=DEMO-AV1",key=key)[2]==av_before
    status,_,data=request(base,skills+"/indicadores?data_referencia=2026-12-29",key=key)
    assert status==200 and json.loads(data)["competencias_cobertura_pct"]==50
    assert json.loads(data)["competencias_minutos_treinamento_revisados"]==90
    status,_,data=request(base,skills+"/contexto?tipo=producao&codigo=DEMO-OP1",key=key)
    assert status==200 and json.loads(data)["referencia"]["dados"]["conformes_declarados"]==96
    assert request(base,pcp+"/detalhes?codigo=DEMO-TURNO1",key=key)[2]==production_before

    # Executive consolidation uses only existing synthetic ledgers, no writes.
    capture={"kind":"production","sector":"DEMO-PRODUCAO","equipment":"DEMO-M1",
             "result":{"oee_pct":81.25,"units_per_running_hour":57.14},"capture_id":"executive-demo"}
    assert request(base,"/api/v2/historico",key=key,payload=capture)[0] == 201
    query="?data_referencia=2026-12-29&equipamento=DEMO-M1&meta_oee=80"
    executive="/api/v3/gestao"
    assert request(base,executive+"/resumo"+query)[0] == 401
    status,_,data=request(base,executive+"/resumo"+query,key=key)
    result=json.loads(data)
    assert status == 200 and result["fontes_disponiveis"] == 19
    assert result["somente_leitura"] and not result["execucao_operacional"]
    assert not result["acao_autorizada"] and not result["leitura_atomica_global"]
    modules=result["modulos"]
    assert modules["estoque"]["indicadores"]["materiais"] >= 1
    assert modules["pcm"]["indicadores"]["conclusoes_preventivas"] == 1
    assert modules["ordens_servico"]["indicadores"]["concluidas"] >= 1
    assert modules["compras"]["indicadores"]["recebidas"] >= 1
    assert modules["qualidade"]["indicadores"]["registros"] >= 1
    assert modules["sgq"]["indicadores"]["encerradas"] == 1
    assert modules["administrativo"]["indicadores"]["sla_pct"] == 100
    assert modules["projetos"]["indicadores"]["metas_atingidas_pct"] == 100
    assert modules["engenharia"]["indicadores"]["mapas_aprovados"] == 1
    assert modules["pcp"]["indicadores"]["atendimento_demanda_encerrada_pct"] == 96
    assert modules["lean"]["indicadores"]["kaizens_meta_atingida_pct"] == 100
    assert modules["logistica"]["indicadores"]["expedicoes_simuladas"] == 1
    assert modules["logistica"]["indicadores"]["contagens_divergentes"] == 1
    assert modules["custos"]["indicadores"]["roi_revisados_positivos_pct"] == 100
    assert modules["crm"]["indicadores"]["crm_sla_pct"] == 100
    assert modules["crm"]["indicadores"]["crm_pedidos_aprovados"] == 1
    assert modules["riscos"]["indicadores"]["riscos_moderados"] == 1
    assert modules["riscos"]["indicadores"]["continuidade_metas_pct"] == 100
    assert modules["sustentabilidade"]["indicadores"]["recursos_metas_atingidas"] == 2
    assert modules["competencias"]["indicadores"]["competencias_cobertura_pct"] == 50
    assert modules["industrial"]["indicadores"]["ultimo_oee_pct"] == 81.25
    assert modules["automacao"]["indicadores"]["aprovados"] == 1
    assert result["metas"][1]["status"] == "atingida"
    status,headers,data=request(base,executive+"/relatorio.csv"+query,key=key)
    assert status == 200 and "attachment" in {k.lower():v for k,v in headers.items()}["content-disposition"]
    assert "ultimo_oee_pct;81.25;80;minimo;atingida" in data.decode("utf-8-sig")



def main(after_verify=None):
    root = Path(__file__).resolve().parents[1]
    key = secrets.token_urlsafe(48)
    with TemporaryDirectory(prefix="qualityrpa-smoke-") as tmp:
        data = Path(tmp)
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
        env = {k: v for k, v in os.environ.items()
               if not k.upper().startswith("QUALITYRPA_")}
        env.update({
            "QUALITYRPA_INTEGRATION_KEY": key,
            "QUALITYRPA_ALLOWED_HOSTS": "127.0.0.1,localhost",
            "QUALITYRPA_ALLOWED_WORKFLOWS": "industrial,documental,automacao",
            "QUALITYRPA_OCR_ENABLED": "false",
            "QUALITYRPA_AUTOMATION_PATH": str(data / "automation.sqlite"),
            "QUALITYRPA_HISTORY_PATH": str(data / "history.sqlite"),
            "QUALITYRPA_INVENTORY_PATH": str(data / "inventory.sqlite"),
            "QUALITYRPA_ASSETS_PATH": str(data / "assets.sqlite"),
            "QUALITYRPA_WORK_ORDERS_PATH": str(data / "orders.sqlite"),
            "QUALITYRPA_PURCHASING_PATH": str(data / "purchases.sqlite"),
            "QUALITYRPA_NC_PATH": str(data / "nc.sqlite"),
            "QUALITYRPA_SGQ_AUDIT_PATH": str(data / "sgq-audit.sqlite"),
            "QUALITYRPA_ADMIN_PATH": str(data / "admin.sqlite"),
            "QUALITYRPA_PROJECTS_PATH": str(data / "projects.sqlite"),
            "QUALITYRPA_ENGINEERING_PATH": str(data / "engineering.sqlite"),
            "QUALITYRPA_PRODUCTION_PLAN_PATH": str(data / "production-plan.sqlite"),
            "QUALITYRPA_LEAN_PATH": str(data / "lean.sqlite"),
            "QUALITYRPA_WAREHOUSE_PATH": str(data / "warehouse.sqlite"),
            "QUALITYRPA_COSTS_PATH": str(data / "costs.sqlite"),
            "QUALITYRPA_CRM_PATH": str(data / "crm.sqlite"),
            "QUALITYRPA_RISK_PATH": str(data / "risks.sqlite"),
            "QUALITYRPA_RESOURCES_PATH": str(data / "resources.sqlite"),
            "QUALITYRPA_SKILLS_PATH": str(data / "skills.sqlite"),
            "QUALITYRPA_AI_AUDIT_PATH": str(data / "audit.sqlite"),
        })
        base = f"http://127.0.0.1:{port}"
        proc = subprocess.Popen(
            [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1",
             "--port", str(port), "--no-access-log"],
            cwd=root, env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        try:
            deadline = time.monotonic() + 30
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    raise RuntimeError("Runtime exited before startup")
                try:
                    if request(base, "/health")[0] == 200:
                        break
                except (URLError, OSError):
                    pass
                time.sleep(0.25)
            else:
                raise RuntimeError("Runtime startup timed out")
            verify(base, key)
            if after_verify is not None:
                after_verify(base, key)
        finally:
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    proc.kill()
                    proc.wait(timeout=10)
    print("LOOPBACK_RUNTIME_SMOKE=PASS")
    print("PORTAL_RUNTIME=PASS")
    print("SYNTHETIC_INVENTORY_RUNTIME=PASS")
    print("SYNTHETIC_PCM_RUNTIME=PASS")
    print("SYNTHETIC_ASSETS_RUNTIME=PASS")
    print("SYNTHETIC_WORK_ORDERS_RUNTIME=PASS")
    print("SYNTHETIC_PURCHASING_RUNTIME=PASS")
    print("SYNTHETIC_NC_RUNTIME=PASS")
    print("SYNTHETIC_SGQ_AUDIT_RUNTIME=PASS")
    print("SYNTHETIC_ADMIN_RUNTIME=PASS")
    print("SYNTHETIC_EXECUTIVE_RUNTIME=PASS")
    print("SYNTHETIC_PROJECTS_RUNTIME=PASS")
    print("SYNTHETIC_ENGINEERING_RUNTIME=PASS")
    print("SYNTHETIC_PCP_RUNTIME=PASS")
    print("SYNTHETIC_LEAN_RUNTIME=PASS")
    print("SYNTHETIC_WAREHOUSE_RUNTIME=PASS")
    print("SYNTHETIC_COSTS_RUNTIME=PASS")
    print("SYNTHETIC_CRM_RUNTIME=PASS")
    print("SYNTHETIC_RISK_RUNTIME=PASS")
    print("SYNTHETIC_RESOURCE_RUNTIME=PASS")
    print("SYNTHETIC_SKILLS_RUNTIME=PASS")
    print("DATABASE_SCOPE=DISPOSABLE_SYNTHETIC")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
