import unittest
from pydantic import ValidationError
from app.material_planning import MaterialPlan, plan_materials


def material(**updates):
    return {"codigo": "DEMO-FILTRO", "estoque_fisico": 12, "reservado": 2,
            "recebimentos_previstos": 4, "demanda_planejada": 15,
            "estoque_minimo": 3, **updates}


class MaterialTests(unittest.TestCase):
    def test_deficit_and_replenishment(self):
        result = plan_materials(MaterialPlan(materiais=[material()]))
        self.assertEqual(result["materiais"], [{
            "codigo": "DEMO-FILTRO", "disponivel_atual": 10,
            "saldo_projetado": -1, "falta_sem_recebimentos": 5,
            "reposicao_sugerida": 4, "situacao": "deficit_projetado"}])
        self.assertEqual(result["materiais_com_deficit_projetado"], 1)
        self.assertTrue(result["revisao_humana"])
        self.assertFalse(result["acao_autorizada"])
        self.assertFalse(result["gravacao_externa"])

    def test_minimum_and_receipt_risk(self):
        result = plan_materials(MaterialPlan(materiais=[
            material(recebimentos_previstos=6),
            material(codigo="DEMO-A", demanda_planejada=4),
            material(codigo="DEMO-B", recebimentos_previstos=8),
        ]))
        self.assertEqual([r["situacao"] for r in result["materiais"]],
                         ["abaixo_do_minimo", "adequado", "adequado"])
        self.assertEqual(result["materiais_com_falta_imediata"], 2)
        self.assertEqual(result["materiais_com_reposicao_sugerida"], 1)
        self.assertEqual(result["materiais_com_deficit_projetado"], 0)

    def test_zero_and_exact_minimum(self):
        row = plan_materials(MaterialPlan(materiais=[material(
            estoque_fisico=0, reservado=0, recebimentos_previstos=3,
            demanda_planejada=0, estoque_minimo=3)]))["materiais"][0]
        self.assertEqual(row["saldo_projetado"], 3)
        self.assertEqual(row["reposicao_sugerida"], 0)

    def test_invalid_inputs(self):
        for row in [material(codigo="REAL-1"), material(reservado=13),
                    material(estoque_fisico=-1), material(reservado=True),
                    material(demanda_planejada="15"), material(estoque_minimo=1.5),
                    material(recebimentos_previstos=1_000_001),
                    material(codigo="DEMO-<script>"), material(extra="no")]:
            with self.subTest(row=row), self.assertRaises(ValidationError):
                MaterialPlan(materiais=[row])
        for rows in [[], [material(), material()],
                     [material(codigo=f"DEMO-{i}") for i in range(101)]]:
            with self.subTest(size=len(rows)), self.assertRaises(ValidationError):
                MaterialPlan(materiais=rows)

    def test_determinism(self):
        plan = MaterialPlan(materiais=[material()])
        self.assertEqual(plan_materials(plan), plan_materials(plan))
