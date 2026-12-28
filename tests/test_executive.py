import csv
import io
import json
import os
import sqlite3
import unittest
from contextlib import closing
from pathlib import Path
from tempfile import TemporaryDirectory

from app import executive
from app.projects import ProjectStore
from app.process_engineering import EngineeringStore
from app.production_planning import ProductionStore
from app.lean import LeanStore
from app.warehouse import WarehouseStore
from app.industrial_costs import CostStore
from app.commercial import CommercialStore
from app.risk_management import RiskStore
from app.sustainability import ResourceStore
from app.competencies import SkillStore
from app.inventory import InventoryStore, MaterialCreate
from app.assets import AssetStore, AssetCreate, PreventiveCreate
from app.work_orders import WorkOrderStore
from app.purchasing import PurchaseStore
from app.nonconformities import NCStore
from app.quality_audits import QualityAuditStore
from app.admin_processes import AdminStore, Process, Request
from app.industrial_history import HistoryStore
from app.automation_workflow import WorkflowStore, WorkflowStart
from test_admin_processes import process, opening, event
from app.admin_processes import Transition


class ExecutiveTests(unittest.TestCase):
    def setUp(self):
        tmp=TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.folder=Path(tmp.name)
        self.paths={name:self.folder/(name+".sqlite") for name in executive.SOURCES}
        self.env={v[0]:str(self.paths[name]) for name,v in executive.SOURCES.items()}
        self.targets={"sla":90,"oee":85,"os_atrasadas":0,"estoque_abaixo":0}

    def read(self,equipment=None):
        return executive.overview("2027-01-02",equipment,self.targets,self.env,clock=lambda:100)

    def test_missing_and_disabled_are_not_zero_or_created(self):
        r=self.read()
        self.assertEqual(r["fontes_disponiveis"],0)
        self.assertEqual(r["fontes_total"],19)
        self.assertTrue(all(m["status"]=="arquivo_ausente" and m["indicadores"]=={} for m in r["modulos"].values()))
        self.assertTrue(all(g["status"]=="sem_dados" for g in r["metas"]))
        self.assertFalse(any(p.exists() for p in self.paths.values()))
        r=executive.overview("2027-01-02",environ={})
        self.assertTrue(all(m["status"]=="nao_configurada" for m in r["modulos"].values()))

    def test_all_source_schemas_and_preservation(self):
        inv=InventoryStore(self.paths["estoque"])
        inv.create(MaterialCreate(codigo="DEMO-ITEM",unidade="UN",estoque_minimo=5))
        asset=AssetStore(self.paths["pcm"])
        asset.create_asset(AssetCreate(codigo="DEMO-M1",categoria="maquina",setor="DEMO-SETOR",localizacao="DEMO-LOCAL",criticidade="alta"))
        asset.create_plan(PreventiveCreate(codigo="DEMO-PM1",equipamento="DEMO-M1",tipo="troca_filtro",
            periodicidade_dias=30,primeiro_vencimento="2026-12-27",duracao_minutos=45,materiais=[]))
        WorkOrderStore(self.paths["ordens_servico"])
        PurchaseStore(self.paths["compras"])
        NCStore(self.paths["qualidade"])
        QualityAuditStore(self.paths["sgq"])
        ProjectStore(self.paths["projetos"])
        EngineeringStore(self.paths["engenharia"])
        ProductionStore(self.paths["pcp"])
        LeanStore(self.paths["lean"])
        WarehouseStore(self.paths["logistica"])
        CostStore(self.paths["custos"])
        CommercialStore(self.paths["crm"])
        RiskStore(self.paths["riscos"])
        ResourceStore(self.paths["sustentabilidade"])
        SkillStore(self.paths["competencias"])
        admin=AdminStore(self.paths["administrativo"])
        admin.create_process(Process(**process()))
        admin.create_request(Request(**opening()))
        workflow=WorkflowStore(self.paths["automacao"],clock=lambda:90)
        workflow.start(WorkflowStart(request_id="exec-demo",ttl_seconds=5,
            ocorrencia={"setor":"Demonstracao","tipo_ocorrencia":"Defeito","descricao":"Defeito sintetico"}))
        history=HistoryStore(self.paths["industrial"])
        history.save("production","DEMO-SETOR","DEMO-M1",{"oee_pct":82.5,"units_per_running_hour":57.14,"private":"DO-NOT-RETURN"})
        history.save("production","REAL-SECTOR","DEMO-M1",{"oee_pct":99.99})
        before={k:p.read_bytes() for k,p in self.paths.items()}
        report=self.read("DEMO-M1")
        self.assertEqual(report["fontes_disponiveis"],19)
        m={k:v["indicadores"] for k,v in report["modulos"].items()}
        self.assertEqual(m["estoque"]["abaixo_minimo"],1)
        self.assertEqual(m["pcm"]["preventivas_atrasadas"],1)
        self.assertEqual(m["automacao"]["expirados"],1)
        self.assertEqual(m["administrativo"]["atrasadas"],1)
        self.assertEqual(m["industrial"]["registros_producao"],1)
        self.assertEqual(m["industrial"]["ultimo_oee_pct"],82.5)
        self.assertEqual(m["industrial"]["ultima_produtividade_un_h"],57.14)
        goals={g["indicador"]:g["status"] for g in report["metas"]}
        self.assertEqual(goals,{"sla_pct":"sem_dados","ultimo_oee_pct":"atencao","atrasadas":"sem_dados","abaixo_minimo":"atencao"})
        self.assertEqual({a["fonte"] for a in report["gargalos_potenciais"]},{"estoque","pcm","administrativo","automacao"})
        self.assertNotIn("DO-NOT-RETURN",json.dumps(report))
        self.assertNotIn("DEMO-ITEM",json.dumps(report))
        self.assertIsNone(self.read()["modulos"]["industrial"]["indicadores"]["ultimo_oee_pct"])
        self.assertEqual(before,{k:p.read_bytes() for k,p in self.paths.items()})

    def test_admin_completion_sla_and_report(self):
        admin=AdminStore(self.paths["administrativo"])
        admin.create_process(Process(**process()))
        admin.create_request(Request(**opening()))
        for d in (event("aprovar","aberta","DEMO-APROVADOR"),
                  event("concluir_tarefa","em_execucao","DEMO-R1",tarefa="DEMO-T1"),
                  event("concluir_tarefa","em_execucao","DEMO-R2",tarefa="DEMO-T2"),
                  event("aprovar_final","em_revisao","DEMO-REVISOR")):
            admin.transition(Transition(**d))
        report=self.read()
        a=report["modulos"]["administrativo"]["indicadores"]
        self.assertEqual((a["concluidas"],a["tarefas_concluidas"],a["sla_pct"]),(1,2,100))
        self.assertEqual(report["metas"][0]["status"],"atingida")
        self.assertFalse(report["leitura_atomica_global"])
        result=executive.report_csv(report)
        rows=list(csv.DictReader(io.StringIO(result.lstrip("\ufeff")),delimiter=";"))
        self.assertTrue(any(r["indicador"]=="sla_pct" and r["valor"]=="100.0" and r["status_meta"]=="atingida" for r in rows))
        self.assertTrue(any(r["fonte"]=="industrial" and r["status_fonte"]=="arquivo_ausente" and r["status_meta"]=="sem_dados" for r in rows))

    def test_collision_foreign_and_unavailable(self):
        p=self.paths["estoque"]
        InventoryStore(p)
        self.env["QUALITYRPA_ASSETS_PATH"]=str(p)
        r=self.read()
        self.assertEqual(r["modulos"]["estoque"]["status"],"colisao_de_caminho")
        self.assertEqual(r["modulos"]["pcm"]["status"],"colisao_de_caminho")
        self.env["QUALITYRPA_ASSETS_PATH"]=str(self.paths["pcm"])
        self.env["QUALITYRPA_AI_AUDIT_PATH"]=str(p)
        self.assertEqual(self.read()["modulos"]["estoque"]["status"],"colisao_de_caminho")
        del self.env["QUALITYRPA_AI_AUDIT_PATH"]
        with closing(sqlite3.connect(self.paths["pcm"])) as db, db:
            db.execute("CREATE TABLE unrelated(secret TEXT)")
            db.execute("INSERT INTO unrelated VALUES ('private')")
        r=self.read()
        self.assertEqual(r["modulos"]["pcm"]["status"],"indisponivel")
        self.assertNotIn("private",json.dumps(r))
        self.assertEqual(r["modulos"]["estoque"]["status"],"disponivel")
        alias=self.folder/"alias.sqlite"
        try:
            os.link(p,alias)
        except OSError:
            return
        self.env["QUALITYRPA_ASSETS_PATH"]=str(alias)
        self.assertEqual(self.read()["modulos"]["estoque"]["status"],"colisao_de_caminho")

    def test_production_sample_validation(self):
        h=HistoryStore(self.paths["industrial"])
        h.save("production","DEMO-SETOR","DEMO-A",{"oee_pct":999,"units_per_running_hour":-1})
        m=self.read("DEMO-A")["modulos"]["industrial"]["indicadores"]
        self.assertIsNone(m["ultimo_oee_pct"])
        self.assertIsNone(m["ultima_produtividade_un_h"])
        self.assertIsNone(executive.bounded_number(True))
        self.assertIsNone(executive.bounded_number(float("inf")))
        self.assertIsNone(executive.bounded_number(float("nan")))
