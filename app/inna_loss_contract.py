"""Synthetic, offline industrial-loss contract. No client, persistence or side effects."""
import json
import re
from pathlib import Path

VERSION = "industrial-loss.v1"
MAX_MINUTES = 525_600
MAX_UNITS = 1_000_000
MAX_COST_CENTS = 10_000_000
EVENT_PATTERN = r"^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$"
FIXED = {
    "schema_version": VERSION,
    "source": "qualityrpa",
    "mode": "synthetic",
    "currency": "BRL",
}
LIMITS = {
    "planned_minutes": (1, MAX_MINUTES),
    "running_minutes": (0, MAX_MINUTES),
    "total_units": (0, MAX_UNITS),
    "good_units": (0, MAX_UNITS),
    "scrap_units": (0, MAX_UNITS),
    "idle_resource_cost_per_hour_cents": (0, MAX_COST_CENTS),
    "unrecoverable_material_cost_per_scrap_unit_cents": (0, MAX_COST_CENTS),
}
RESPONSE_FIXED = {
    "schema_version": VERSION,
    "source": "qualityrpa",
    "mode": "synthetic",
    "currency": "BRL",
    "review_required": True,
    "verified": False,
    "action_authorized": False,
    "autonomous_execution": False,
}
MAX_IDLE_CENTS = MAX_MINUTES * MAX_COST_CENTS // 60
MAX_SCRAP_CENTS = MAX_UNITS * MAX_COST_CENTS
RESULT_LIMITS = {
    "downtime_minutes": (0, MAX_MINUTES),
    "scrap_units": (0, MAX_UNITS),
    "unclassified_units": (0, MAX_UNITS),
    "estimated_idle_resource_cost_cents": (0, MAX_IDLE_CENTS),
    "estimated_unrecoverable_scrap_material_cost_cents": (0, MAX_SCRAP_CENTS),
    "estimated_total_cost_cents": (0, MAX_IDLE_CENTS + MAX_SCRAP_CENTS),
}


class ContractError(ValueError):
    """Neutral error; never echoes submitted data."""


def _schema(fixed, limits, title):
    fields = {k: {"type": "boolean" if type(v) is bool else "string",
                  "const": v} for k, v in fixed.items()}
    fields["event_id"] = {"type": "string", "pattern": EVENT_PATTERN,
                          "minLength": 36, "maxLength": 36}
    fields.update({k: {"type": "integer", "minimum": a, "maximum": b}
                   for k, (a, b) in limits.items()})
    return {"$schema": "https://json-schema.org/draft/2020-12/schema",
            "title": title, "type": "object", "properties": fields,
            "required": list(fields), "additionalProperties": False}


def request_schema():
    return _schema(FIXED, LIMITS, "Industrial loss synthetic request v1")


def response_schema():
    return _schema(RESPONSE_FIXED, RESULT_LIMITS, "Industrial loss advisory result v1")


def _validate(data, fixed, limits):
    expected = set(fixed) | set(limits) | {"event_id"}
    if type(data) is not dict or set(data) != expected:
        raise ContractError("Invalid contract fields")
    for k, v in fixed.items():
        if type(data[k]) is not type(v) or data[k] != v:
            raise ContractError("Invalid contract boundary")
    if type(data["event_id"]) is not str or not re.fullmatch(EVENT_PATTERN, data["event_id"]):
        raise ContractError("Invalid event identifier")
    for k, (lower, upper) in limits.items():
        if type(data[k]) is not int or not lower <= data[k] <= upper:
            raise ContractError("Invalid integer or outside pilot range")


def estimate_loss(data):
    """Calculate only explicit, disjoint cost components in integer BRL cents."""
    _validate(data, FIXED, LIMITS)
    if data["running_minutes"] > data["planned_minutes"]:
        raise ContractError("Inconsistent times")
    if data["good_units"] + data["scrap_units"] > data["total_units"]:
        raise ContractError("Inconsistent units")
    if not data["running_minutes"] and data["total_units"]:
        raise ContractError("Production without running time")
    downtime = data["planned_minutes"] - data["running_minutes"]
    # Whole cents: round nonnegative amounts half-up, using only integers.
    idle_cost = (downtime * data["idle_resource_cost_per_hour_cents"] + 30) // 60
    scrap_cost = data["scrap_units"] * data["unrecoverable_material_cost_per_scrap_unit_cents"]
    result = {
        **RESPONSE_FIXED,
        "event_id": data["event_id"],
        "downtime_minutes": downtime,
        "scrap_units": data["scrap_units"],
        "unclassified_units": data["total_units"] - data["good_units"] - data["scrap_units"],
        "estimated_idle_resource_cost_cents": idle_cost,
        "estimated_unrecoverable_scrap_material_cost_cents": scrap_cost,
        "estimated_total_cost_cents": idle_cost + scrap_cost,
    }
    _validate(result, RESPONSE_FIXED, RESULT_LIMITS)
    return result


def decode_request(raw):
    """Decode a bounded UTF-8 JSON fixture; reject ambiguous duplicate fields."""
    if type(raw) is not bytes or len(raw) > 8192:
        raise ContractError("Invalid fixture size")

    def pairs(items):
        value = {}
        for key, item in items:
            if key in value:
                raise ContractError("Duplicate JSON field")
            value[key] = item
        return value

    def reject_constant(_):
        raise ContractError("Invalid JSON constant")

    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs,
                           parse_constant=reject_constant)
    except (UnicodeError, ValueError, RecursionError):
        raise ContractError("Invalid JSON fixture") from None
    _validate(value, FIXED, LIMITS)
    return value


def main():
    fixture = Path(__file__).resolve().parents[1] / "integrations" / "inna" / "example.synthetic.json"
    with fixture.open("rb") as stream:
        data = decode_request(stream.read(8193))
    print(json.dumps(estimate_loss(data), indent=2, ensure_ascii=False))
    print("OFFLINE_CONTRACT_DEMO=PASS")
    print("INNA_RUNTIME=NOT_CONNECTED")
    print("PRODUCTION_PROMOTION=BLOCKED")


if __name__ == "__main__":
    main()
