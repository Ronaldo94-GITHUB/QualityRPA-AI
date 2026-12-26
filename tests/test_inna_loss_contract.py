import json
from pathlib import Path
import unittest

from app.inna_loss_contract import (
    ContractError, MAX_COST_CENTS, MAX_MINUTES, MAX_UNITS,
    decode_request, estimate_loss, request_schema, response_schema,
)

ROOT = Path(__file__).resolve().parents[1] / "integrations" / "inna"
SAMPLE = json.loads((ROOT / "example.synthetic.json").read_text(encoding="utf-8"))


class IndustrialLossContractTests(unittest.TestCase):
    def test_sample_is_deterministic(self):
        result = estimate_loss(SAMPLE)
        self.assertEqual(result, estimate_loss(SAMPLE))
        self.assertEqual(result, json.loads((ROOT / "example.result.json").read_text(encoding="utf-8")))
        self.assertEqual(result["downtime_minutes"], 60)
        self.assertEqual(result["estimated_idle_resource_cost_cents"], 12000)
        self.assertEqual(result["estimated_unrecoverable_scrap_material_cost_cents"], 15000)
        self.assertEqual(result["estimated_total_cost_cents"], 27000)
        self.assertEqual(result["event_id"], SAMPLE["event_id"])

    def test_no_authorization(self):
        result = estimate_loss(SAMPLE)
        self.assertIs(result["review_required"], True)
        for k in ("verified", "action_authorized", "autonomous_execution"):
            self.assertIs(result[k], False)

    def test_unknown_units_not_counted_as_scrap(self):
        result = estimate_loss({**SAMPLE, "good_units": 380})
        self.assertEqual(result["unclassified_units"], 10)
        self.assertEqual(result["estimated_total_cost_cents"], 27000)

    def test_zero_cost_or_no_losses(self):
        self.assertEqual(estimate_loss({**SAMPLE, "idle_resource_cost_per_hour_cents": 0,
            "unrecoverable_material_cost_per_scrap_unit_cents": 0})["estimated_total_cost_cents"], 0)
        self.assertEqual(estimate_loss({**SAMPLE, "running_minutes": 480,
            "good_units": 400, "scrap_units": 0})["estimated_total_cost_cents"], 0)

    def test_cent_rounding(self):
        data = {**SAMPLE, "running_minutes": 479, "scrap_units": 0,
                "idle_resource_cost_per_hour_cents": 30}
        self.assertEqual(estimate_loss(data)["estimated_total_cost_cents"], 1)
        self.assertEqual(estimate_loss({**data, "idle_resource_cost_per_hour_cents": 29})
                         ["estimated_total_cost_cents"], 0)

    def test_all_downtime_without_production(self):
        result = estimate_loss({**SAMPLE, "running_minutes": 0,
            "total_units": 0, "good_units": 0, "scrap_units": 0})
        self.assertEqual(result["estimated_total_cost_cents"], 96000)

    def test_reject_boundary_bypasses(self):
        for changes in ({"mode": "production"}, {"currency": "USD"},
                        {"schema_version": "industrial-loss.v2"}, {"source": "inna"},
                        {"cpf": "synthetic-not-allowed"}, {"action_authorized": True},
                        {"event_id": "invalid"}, {"event_id": SAMPLE["event_id"] + "\n"},
                        {"event_id": SAMPLE["event_id"].upper().replace("8000", "A000")}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                estimate_loss({**SAMPLE, **changes})

    def test_reject_numeric_coercion_and_out_of_range(self):
        for changes in ({"planned_minutes": True}, {"running_minutes": 1.0},
                        {"scrap_units": "10"}, {"total_units": MAX_UNITS + 1},
                        {"planned_minutes": MAX_MINUTES + 1},
                        {"idle_resource_cost_per_hour_cents": MAX_COST_CENTS + 1},
                        {"good_units": -1}, {"planned_minutes": 0},
                        {"unrecoverable_material_cost_per_scrap_unit_cents": float("nan")}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                estimate_loss({**SAMPLE, **changes})

    def test_reject_inconsistent_inputs(self):
        for changes in ({"running_minutes": 481}, {"good_units": 391},
                        {"running_minutes": 0}, {"total_units": 0}):
            with self.subTest(changes=changes), self.assertRaises(ContractError):
                estimate_loss({**SAMPLE, **changes})

    def test_required_fields_and_no_mutation(self):
        for name in SAMPLE:
            with self.subTest(name=name), self.assertRaises(ContractError):
                estimate_loss({k: v for k, v in SAMPLE.items() if k != name})
        before = dict(SAMPLE)
        estimate_loss(SAMPLE)
        self.assertEqual(SAMPLE, before)

    def test_decode_adversarial_json(self):
        for raw in (b'{"mode":"synthetic","mode":"production"}', b'{"x":NaN}',
                    b'\xff', b'[' * 8193, b'null', b'{"x": Infinity}',
                    b'[' * 1500 + b']' * 1500):
            with self.subTest(raw_length=len(raw)), self.assertRaises(ContractError):
                decode_request(raw)
        self.assertEqual(decode_request(json.dumps(SAMPLE).encode()), SAMPLE)

    def test_schemas_match_implementation(self):
        for kind, factory in (("request", request_schema), ("response", response_schema)):
            with self.subTest(kind=kind):
                schema = json.loads((ROOT / ("industrial-loss.v1." + kind + ".schema.json"))
                                    .read_text(encoding="utf-8"))
                self.assertEqual(schema, factory())
                self.assertFalse(schema["additionalProperties"])
                self.assertEqual(set(schema["required"]), set(schema["properties"]))

    def test_result_safe_integer_range(self):
        result = estimate_loss({**SAMPLE, "planned_minutes": MAX_MINUTES,
            "running_minutes": 1, "total_units": MAX_UNITS, "good_units": 0,
            "scrap_units": MAX_UNITS, "idle_resource_cost_per_hour_cents": MAX_COST_CENTS,
            "unrecoverable_material_cost_per_scrap_unit_cents": MAX_COST_CENTS})
        self.assertLess(result["estimated_total_cost_cents"], 2**53)


if __name__ == "__main__":
    unittest.main()
