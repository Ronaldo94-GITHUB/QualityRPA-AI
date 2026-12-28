import unittest
from pydantic import ValidationError
from app.maintenance_planning import MaintenancePlan, plan_maintenance


def task(code="DEMO-PM-1", **changes):
    return {"codigo": code, "equipamento":"DEMO-M1", "tipo":"troca_filtro",
            "prioridade":"alta", "vencimento":"2026-12-27", "duracao_minutos":60,
            "materiais":[{"codigo":"DEMO-FILTRO","quantidade":5}], **changes}


def plan(tasks, **changes):
    return MaintenancePlan(**{"data_referencia":"2026-12-27","horizonte_dias":7,
                              "tarefas":tasks, **changes})


class MaintenancePlanningTests(unittest.TestCase):
    def setUp(self):
        self.stock = [{"codigo":"DEMO-FILTRO","unidade":"UN","disponivel":8},
                      {"codigo":"DEMO-B","unidade":"UN","disponivel":4}]

    def test_preventives_share_availability_without_double_counting(self):
        data = plan([task(), task("DEMO-PM-2", prioridade="critica")])
        result = plan_maintenance(data,self.stock)
        first, second = result["tarefas"]
        self.assertEqual(first["codigo"],"DEMO-PM-2")
        self.assertEqual(first["situacao"],"materiais_disponiveis")
        self.assertEqual(second["materiais"][0]["falta"],2)
        self.assertEqual(second["situacao"],"pendencia_material")
        self.assertEqual(result["necessidades"][0]["demanda_total"],10)
        self.assertEqual(result["necessidades"][0]["falta_total"],2)
        self.assertEqual(result["necessidades"][0]["saldo_simulado"],3)
        self.assertEqual(self.stock[0]["disponivel"],8)
        self.assertFalse(result["reservas_reais_criadas"])
        self.assertFalse(result["acao_autorizada"])

    def test_blocked_task_does_not_allocate_partial_materials(self):
        data=plan([task(materiais=[{"codigo":"DEMO-FILTRO","quantidade":8},
                                  {"codigo":"DEMO-B","quantidade":5}]),
                   task("DEMO-PM-2",prioridade="normal")])
        result=plan_maintenance(data,self.stock)
        self.assertEqual(result["tarefas"][0]["situacao"],"pendencia_material")
        self.assertFalse(result["tarefas"][0]["alocacao_simulada"])
        self.assertEqual(result["tarefas"][1]["materiais"][0]["disponivel_simulado_antes"],8)
        self.assertTrue(result["tarefas"][1]["alocacao_simulada"])

    def test_overdue_and_horizon_inclusive(self):
        data=plan([task(vencimento="2026-12-26",materiais=[]),
                   task("DEMO-PM-2",vencimento="2027-01-02",materiais=[]),
                   task("DEMO-PM-3",vencimento="2027-01-03")])
        result=plan_maintenance(data,self.stock)
        self.assertEqual(result["fim_horizonte_inclusivo"],"2027-01-02")
        self.assertEqual([r["periodo"] for r in result["tarefas"]],
                         ["atrasada","no_horizonte","fora_horizonte"])
        self.assertEqual(result["tarefas_no_escopo"],2)
        self.assertEqual(result["tarefas_atrasadas"],1)
        self.assertEqual(result["minutos_planejados"],120)
        self.assertEqual(result["necessidades"],[])
        self.assertFalse(result["tarefas"][0]["alocacao_simulada"])

    def test_missing_material_unknown_unit(self):
        result=plan_maintenance(plan([task(materiais=[{"codigo":"DEMO-Z","quantidade":2}])]),self.stock)
        detail=result["tarefas"][0]["materiais"][0]
        self.assertFalse(detail["cadastrado"])
        self.assertIsNone(detail["unidade"])
        self.assertEqual(detail["falta"],2)
        self.assertEqual(result["tarefas_com_pendencia"],1)

    def test_deterministic_order(self):
        tasks=[task("DEMO-B",vencimento="2026-12-28"),
               task("DEMO-A",vencimento="2026-12-28"),
               task("DEMO-C",vencimento="2026-12-27")]
        a=plan_maintenance(plan(tasks),self.stock)
        b=plan_maintenance(plan(list(reversed(tasks))),self.stock)
        self.assertEqual(a,b)
        self.assertEqual([r["codigo"] for r in a["tarefas"]],["DEMO-C","DEMO-A","DEMO-B"])

    def test_input_bounds_and_duplicate_codes(self):
        for changes in [{"horizonte_dias":0},{"horizonte_dias":91},{"horizonte_dias":True},
                        {"data_referencia":"2026-02-30"},{"data_referencia":"2101-01-01"},
                        {"extra":"invalid"}]:
            with self.subTest(changes=changes),self.assertRaises(ValidationError):
                plan([task()],**changes)
        for row in [task(equipamento="REAL"),task(vencimento="2026-02-30"),
                    task(duracao_minutos=0),task(duracao_minutos=True),
                    task(materiais=[{"codigo":"DEMO-FILTRO","quantidade":0}]),
                    task(materiais=[{"codigo":"DEMO-A","quantidade":1}]*2),
                    task(materiais=[{"codigo":"DEMO-A","quantidade":True}])]:
            with self.subTest(row=row),self.assertRaises(ValidationError):
                plan([row])
        for rows in [[],[task(),task()],[task("DEMO-PM-"+str(i)) for i in range(101)]]:
            with self.subTest(size=len(rows)),self.assertRaises(ValidationError):
                plan(rows)
