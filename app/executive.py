"""IND10: read-only demonstration executive reporting over existing local ledgers."""
import csv
import io
import json
import math
import os
import sqlite3
import time
from contextlib import closing
from pathlib import Path

from app.inventory import APPLICATION_ID, now
from app.assets import APP_ID as ASSETS_ID
from app.work_orders import APP_ID as ORDERS_ID
from app.purchasing import APP_ID as PURCHASE_ID
from app.nonconformities import APP_ID as NC_ID
from app.quality_audits import APP_ID as SGQ_ID
from app.admin_processes import APP_ID as ADMIN_ID
from app.projects import APP_ID as PROJECT_ID, project_metrics
from app.process_engineering import APP_ID as ENGINEERING_ID, engineering_metrics
from app.production_planning import APP_ID as PRODUCTION_ID, planning_metrics

from app.lean import APP_ID as LEAN_ID, lean_metrics

from app.warehouse import APP_ID as WAREHOUSE_ID, warehouse_metrics

from app.industrial_costs import APP_ID as COST_ID, cost_metrics
from app.commercial import APP_ID as CRM_ID, commercial_metrics, TABLES as CRM_TABLES
from app.risk_management import APP_ID as RISK_ID, risk_metrics, TABLES as RISK_TABLES

from app.sustainability import APP_ID as RESOURCE_ID, resource_metrics, TABLES as RESOURCE_TABLES

from app.competencies import APP_ID as SKILL_ID, skill_metrics, TABLES as SKILL_TABLES

# No store constructors: reporting never creates or migrates databases.
# Each source has an independent read transaction. No cross-ledger atomicity.
SOURCES = {
    "estoque": ("QUALITYRPA_INVENTORY_PATH", APPLICATION_ID, {"materials","movements"}),
    "pcm": ("QUALITYRPA_ASSETS_PATH", ASSETS_ID, {"assets","preventive_plans","completions"}),
    "ordens_servico": ("QUALITYRPA_WORK_ORDERS_PATH", ORDERS_ID, {"orders","order_events"}),
    "compras": ("QUALITYRPA_PURCHASING_PATH", PURCHASE_ID, {"suppliers","purchase_requests","quotes","purchase_events"}),
    "qualidade": ("QUALITYRPA_NC_PATH", NC_ID, {"nc_records","nc_investigations","nc_actions","nc_events"}),
    "sgq": ("QUALITYRPA_SGQ_AUDIT_PATH", SGQ_ID, {"document_revisions","quality_audits","sgq_events"}),
    "administrativo": ("QUALITYRPA_ADMIN_PATH", ADMIN_ID, {"admin_processes","admin_requests","admin_events"}),
    "projetos": ("QUALITYRPA_PROJECTS_PATH", PROJECT_ID, {"improvement_projects","improvement_tasks","improvement_events"}),
    "engenharia": ("QUALITYRPA_ENGINEERING_PATH", ENGINEERING_ID, {"engineering_revisions","engineering_events"}),
    "pcp": ("QUALITYRPA_PRODUCTION_PLAN_PATH", PRODUCTION_ID, {"production_shifts","production_orders","production_events"}),
    "lean": ("QUALITYRPA_LEAN_PATH", LEAN_ID, {"lean_studies","lean_events"}),
    "logistica": ("QUALITYRPA_WAREHOUSE_PATH", WAREHOUSE_ID, {"warehouse_locations","warehouse_lots","warehouse_picks","warehouse_allocations","warehouse_events","warehouse_counts"}),
    "custos": ("QUALITYRPA_COSTS_PATH", COST_ID, {"cost_centers","cost_studies","cost_events"}),
    "crm": ("QUALITYRPA_CRM_PATH", CRM_ID, CRM_TABLES),
    "riscos": ("QUALITYRPA_RISK_PATH", RISK_ID, RISK_TABLES),
    "sustentabilidade": ("QUALITYRPA_RESOURCES_PATH", RESOURCE_ID, RESOURCE_TABLES),
    "competencias": ("QUALITYRPA_SKILLS_PATH", SKILL_ID, SKILL_TABLES),
    "industrial": ("QUALITYRPA_HISTORY_PATH", 0, {"history","history_requests"}),
    "automacao": ("QUALITYRPA_AUTOMATION_PATH", 0, {"workflows"}),
}
LABELS = {
    "estoque":"Estoque e almoxarifado", "pcm":"Ativos e manutenção preventiva",
    "ordens_servico":"Ordens de serviço", "compras":"Compras e suprimentos",
    "qualidade":"Não conformidades", "sgq":"Auditorias e documentos",
    "administrativo":"Processos administrativos", "projetos":"Projetos e melhoria contínua", "engenharia":"Engenharia de processos", "pcp":"Planejamento e controle da produção", "industrial":"Histórico industrial",
    "competencias":"Competências e treinamentos", "sustentabilidade":"Energia, recursos e sustentabilidade", "riscos":"Riscos e continuidade", "crm":"Comercial e atendimento", "automacao":"Automation Center", "custos":"Custos industriais e produtividade", "logistica":"Logística e gestão de armazéns", "lean":"Lean Manufacturing e Kaizen",
}


def n(db, sql, args=()):
    return db.execute(sql,args).fetchone()[0]


def counts(db, table, states):
    # Table and states are internal constants.
    found = dict(db.execute(f"SELECT status,count(*) FROM {table} GROUP BY status"))
    if set(found)-set(states):
        raise ValueError("Unexpected status")
    return {s:found.get(s,0) for s in states}


def pct(numerator, denominator):
    return round(numerator*100/denominator,2) if denominator else None


def bounded_number(value, maximum=None):
    if type(value) not in (int,float):
        return None
    if not 0 <= value or (maximum is not None and value > maximum):
        return None
    try:
        return round(value,2) if math.isfinite(value) else None
    except (OverflowError,ValueError):
        return None


def read_metrics(db, source, reference, equipment, clock):
    if source == "estoque":
        return {"materiais":n(db,"SELECT count(*) FROM materials"),
                "abaixo_minimo":n(db,"SELECT count(*) FROM materials WHERE estoque_fisico-reservado<estoque_minimo"),
                "sem_disponibilidade":n(db,"SELECT count(*) FROM materials WHERE estoque_fisico=reservado")}
    if source == "pcm":
        return {"ativos":n(db,"SELECT count(*) FROM assets"),
                "ativos_criticos":n(db,"SELECT count(*) FROM assets WHERE criticidade='critica'"),
                "planos_preventivos":n(db,"SELECT count(*) FROM preventive_plans"),
                "preventivas_atrasadas":n(db,"SELECT count(*) FROM preventive_plans WHERE proximo_vencimento<?",(reference,)),
                "conclusoes_preventivas":n(db,"SELECT count(*) FROM completions")}
    if source == "ordens_servico":
        c=counts(db,"orders",("aberta","aprovada","em_atendimento","concluida","rejeitada","cancelada"))
        active=c["aberta"]+c["aprovada"]+c["em_atendimento"]
        return {"ordens":sum(c.values()),"ativas":active,"em_atendimento":c["em_atendimento"],
                "concluidas":c["concluida"],"rejeitadas_canceladas":c["rejeitada"]+c["cancelada"],
                "atrasadas":n(db,"SELECT count(*) FROM orders WHERE status IN ('aberta','aprovada','em_atendimento') AND prazo<?",(reference,)),
                "conclusao_pct":pct(c["concluida"],active+c["concluida"])}
    if source == "compras":
        c=counts(db,"purchase_requests",("aberta","aprovada","recebida","rejeitada","cancelada"))
        return {"solicitacoes":sum(c.values()),"aguardando_aprovacao":c["aberta"],
                "aprovadas_pendentes_recebimento":c["aprovada"],"recebidas":c["recebida"],
                "fornecedores":n(db,"SELECT count(*) FROM suppliers")}
    if source == "qualidade":
        c=counts(db,"nc_records",("aberta","plano_acao","em_execucao","verificacao","encerrada","ineficaz","cancelada"))
        checks=dict(db.execute("SELECT eficaz,count(*) FROM nc_events WHERE tipo='verificar' GROUP BY eficaz"))
        good,bad=checks.get(1,0),checks.get(0,0)
        return {"registros":sum(c.values()),"ativas":sum(c[s] for s in ("aberta","plano_acao","em_execucao","verificacao")),
                "encerradas":c["encerrada"],"ineficazes":c["ineficaz"],
                "atrasadas":n(db,"SELECT count(*) FROM nc_records WHERE status IN ('aberta','plano_acao','em_execucao','verificacao') AND prazo<?",(reference,)),
                "verificacoes_eficazes":good,"verificacoes_ineficazes":bad,"eficacia_pct":pct(good,good+bad)}
    if source == "sgq":
        c=counts(db,"quality_audits",("planejada","em_revisao","encerrada","rejeitada","cancelada"))
        d=counts(db,"document_revisions",("rascunho","vigente","substituida","rejeitada","obsoleta"))
        return {"auditorias":sum(c.values()),"planejadas":c["planejada"],"em_revisao":c["em_revisao"],
                "encerradas":c["encerrada"],"planejadas_atrasadas":n(db,"SELECT count(*) FROM quality_audits WHERE status='planejada' AND data_planejada<?",(reference,)),
                "documentos_vigentes":d["vigente"],"revisoes_rascunho":d["rascunho"]}
    if source == "administrativo":
        # The current snapshot, not an as-of historical reconstruction. Project
        # only validated aggregate counters, never actor/evidence/request IDs.
        statuses={s:0 for s in ("aberta","em_execucao","em_revisao","concluida","rejeitada","cancelada")}
        overdue=completed_tasks=total_tasks=on_time=0
        for (raw,) in db.execute("SELECT registro FROM admin_requests LIMIT 501"):
            r=json.loads(raw)
            st=r["status"]
            statuses[st]+=1
            if sum(statuses.values())>500:
                raise ValueError("Unexpected demonstration limit")
            if st in ("aberta","em_execucao","em_revisao") and r["prazo"]<reference:
                overdue+=1
            if st=="concluida":
                on_time+=r["data_encerramento"]<=r["prazo"]
            tasks=r["tarefas"]
            if not 1<=len(tasks)<=8:
                raise ValueError("Invalid task snapshot")
            total_tasks+=len(tasks)
            completed_tasks+=sum(t["status"]=="concluida" for t in tasks)
        return {"processos":n(db,"SELECT count(*) FROM admin_processes"),"solicitacoes":sum(statuses.values()),
                "em_execucao":statuses["em_execucao"],"em_revisao":statuses["em_revisao"],
                "ativas":sum(statuses[s] for s in ("aberta","em_execucao","em_revisao")),
                "atrasadas":overdue,"concluidas":statuses["concluida"],
                "tarefas_concluidas":completed_tasks,"tarefas_total":total_tasks,
                "sla_pct":pct(on_time,statuses["concluida"])}
    if source == "projetos":
        return project_metrics(db,reference)
    if source == "engenharia":
        return engineering_metrics(db)
    if source == "pcp":
        return planning_metrics(db,reference)
    if source == "lean":
        return lean_metrics(db,reference)
    if source == "logistica":
        return warehouse_metrics(db,reference)
    if source == "custos":
        return cost_metrics(db,reference)
    if source == "crm":
        return commercial_metrics(db,reference)
    if source == "riscos":
        return {k:v for k,v in risk_metrics(db,reference).items() if not k.startswith("matriz_")}
    if source == "sustentabilidade":
        return resource_metrics(db,reference)
    if source == "competencias":
        return skill_metrics(db,reference)
    if source == "industrial":
        # History records are client-reported, not verified. Only consider
        # demo-labelled records. No mixed-equipment OEE or raw content leaks.
        where="substr(sector,1,5)='DEMO-' AND substr(equipment,1,5)='DEMO-'"
        grouped=dict(db.execute("SELECT kind,count(*) FROM history WHERE "+where+" GROUP BY kind"))
        result={"registros_producao":grouped.get("production",0),"registros_manutencao":grouped.get("maintenance",0),
                "registros_qualidade":grouped.get("quality",0),"ultimo_oee_pct":None,"ultima_produtividade_un_h":None}
        if equipment:
            row=db.execute("SELECT result FROM history WHERE "+where+" AND kind='production' AND equipment=? ORDER BY created DESC,id DESC LIMIT 1",(equipment,)).fetchone()
            if row:
                value=json.loads(row[0])
                if not isinstance(value,dict):
                    raise ValueError("Unexpected history payload")
                result["ultimo_oee_pct"]=bounded_number(value.get("oee_pct"),100)
                result["ultima_produtividade_un_h"]=bounded_number(value.get("units_per_running_hour"),1_000_000_000)
        return result
    if source == "automacao":
        states=dict(db.execute("""SELECT CASE WHEN status='pending' AND expires<=? THEN 'expired'
            ELSE status END AS state,count(*) FROM workflows GROUP BY state""",(clock(),)))
        if set(states)-{"pending","approved","rejected","cancelled","expired"}:
            raise ValueError("Unexpected workflow states")
        return {"processos":sum(states.values()),"pendentes":states.get("pending",0),
                "aprovados":states.get("approved",0),"rejeitados":states.get("rejected",0),
                "cancelados":states.get("cancelled",0),"expirados":states.get("expired",0)}
    raise ValueError("Unknown source")


def inspect(source,path,reference,equipment,clock):
    variable,app_id,tables=SOURCES[source]
    with closing(sqlite3.connect(path.as_uri()+"?mode=ro",uri=True,timeout=1)) as db:
        db.execute("PRAGMA query_only=ON")
        db.execute("PRAGMA trusted_schema=OFF")
        # Bound pathological input DB queries without mutating data.
        deadline=time.monotonic()+2
        db.set_progress_handler(lambda: int(time.monotonic()>deadline),1000)
        db.execute("BEGIN")
        if n(db,"PRAGMA application_id")!=app_id or n(db,"PRAGMA user_version")!=(1 if app_id else 0):
            raise ValueError("Unexpected database identity")
        names={r[0] for r in db.execute("SELECT name FROM sqlite_master WHERE type='table'")}
        if not tables<=names:
            raise ValueError("Unexpected database schema")
        return read_metrics(db,source,reference,equipment,clock)


def goal(source,metric,target,comparison,readings):
    metrics=readings[source]["indicadores"]
    value=metrics.get(metric)
    if (source=="estoque" and not metrics.get("materiais")) or (source=="ordens_servico" and not metrics.get("ordens")):
        value=None
    status="sem_dados" if value is None else (
        "atingida" if (value>=target if comparison=="minimo" else value<=target) else "atencao")
    return {"fonte":source,"indicador":metric,"valor":value,"meta":target,"comparacao":comparison,"status":status}


def overview(reference,equipment=None,targets=None,environ=None,clock=time.time):
    env=os.environ if environ is None else environ
    targets=targets or {"sla":90,"oee":85,"os_atrasadas":0,"estoque_abaixo":0}
    paths={}
    invalid=set()
    for name,(var,_,_) in SOURCES.items():
        value=env.get(var)
        if value:
            try:
                paths[name]=Path(value).resolve()
            except (OSError,RuntimeError,ValueError):
                invalid.add(name)
    # Prevent both direct aliases and hard-link aliases (including AI audit).
    all_paths=dict(paths)
    if env.get("QUALITYRPA_AI_AUDIT_PATH"):
        try:
            all_paths["ai_audit"]=Path(env["QUALITYRPA_AI_AUDIT_PATH"]).resolve()
        except (OSError,RuntimeError,ValueError):
            pass
    collisions=set()
    for i,(left,a) in enumerate(all_paths.items()):
        for right,b in list(all_paths.items())[i+1:]:
            try:
                if a==b or (a.exists() and b.exists() and a.samefile(b)):
                    collisions.update((left,right))
            except OSError:
                invalid.update((left,right))
    modules={}
    for name in SOURCES:
        metrics={}
        if name in collisions:
            status="colisao_de_caminho"
        elif name in invalid:
            status="indisponivel"
        elif name not in paths:
            status="nao_configurada"
        else:
            try:
                if not paths[name].is_file():
                    status="arquivo_ausente"
                else:
                    metrics=inspect(name,paths[name],reference,equipment,clock)
                    status="disponivel"
            except (sqlite3.Error,OSError,ValueError,TypeError,KeyError,OverflowError,RuntimeError):
                status="indisponivel"
        modules[name]={"nome":LABELS[name],"status":status,"indicadores":metrics}
    goals=[goal("administrativo","sla_pct",targets["sla"],"minimo",modules),
           goal("industrial","ultimo_oee_pct",targets["oee"],"minimo",modules),
           goal("ordens_servico","atrasadas",targets["os_atrasadas"],"maximo",modules),
           goal("estoque","abaixo_minimo",targets["estoque_abaixo"],"maximo",modules)]
    alerts=[]
    for source,metric in (("estoque","abaixo_minimo"),("pcm","preventivas_atrasadas"),("ordens_servico","atrasadas"),
                          ("compras","aguardando_aprovacao"),("qualidade","atrasadas"),("sgq","planejadas_atrasadas"),
                          ("administrativo","atrasadas"),("projetos","atrasados"),("projetos","tarefas_atrasadas"),("engenharia","mapas_com_deficit_capacidade"),("pcp","ordens_pcp_atrasadas"),("pcp","ordens_pcp_programadas_apos_prazo"),("lean","lean_atrasados"),("logistica","lotes_vencidos"),("logistica","contagens_divergentes"),("custos","custos_atrasados"),("crm","crm_oportunidades_atrasadas"),("crm","crm_pedidos_atrasados"),("crm","crm_atendimentos_atrasados"),("riscos","riscos_criticos"),("riscos","riscos_revisoes_atrasadas"),("riscos","mitigacoes_atrasadas"),("riscos","incidentes_atrasados"),("riscos","continuidade_atrasadas"),("sustentabilidade","recursos_atrasados"),("competencias","competencias_revisoes_atrasadas"),("competencias","competencias_planos_atrasados"),("competencias","competencias_validade_vencida"),("automacao","expirados")):
        value=modules[source]["indicadores"].get(metric)
        if value is not None and value>0:
            alerts.append({"fonte":source,"indicador":metric,"quantidade":value})
    return {"data_referencia":reference,"capturado_em":now(),"equipamento_demo":equipment,
            "escopo":"estado atual por fonte; data de referencia compara prazos; nao e historico ponto-no-tempo",
            "leitura_atomica_global":False,"metas_exemplificativas":True,
            "fontes_disponiveis":sum(m["status"]=="disponivel" for m in modules.values()),
            "fontes_total":len(modules),"modulos":modules,"metas":goals,"gargalos_potenciais":alerts,
            "somente_leitura":True,"dados_verificados":False,"execucao_operacional":False}


def report_csv(report):
    stream=io.StringIO(newline="")
    writer=csv.writer(stream,delimiter=";",lineterminator="\r\n")
    writer.writerow(("data_referencia","capturado_em","equipamento_demo","escopo","fonte","status_fonte","indicador","valor","meta_exemplificativa","comparacao","status_meta"))
    goals={(g["fonte"],g["indicador"]):g for g in report["metas"]}
    for key,module in report["modulos"].items():
        entries=dict(module["indicadores"])
        for (source,metric) in goals:
            if source==key:
                entries.setdefault(metric,None)
        if not entries:
            entries={"":None}
        for metric,value in entries.items():
            g=goals.get((key,metric),{})
            writer.writerow((report["data_referencia"],report["capturado_em"],report["equipamento_demo"],report["escopo"],
                             key,module["status"],metric,value,
                             g.get("meta"),g.get("comparacao"),g.get("status")))
    return "\ufeff"+stream.getvalue()
