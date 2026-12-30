"""IND34-C1: synthetic retention review planning, never content disposal."""
from dataclasses import asdict, dataclass
from datetime import date
import hashlib
import json
import re

from app.identity import Unavailable

TENANTS = ("DEMO-A", "DEMO-B")
VERSIONS = {"rascunho": 1, "vigente": 2, "rejeitada": 2,
            "substituida": 3, "obsoleta": 3}
TERMINAL = ("rejeitada", "substituida", "obsoleta")
LIMIT = 4096


@dataclass(frozen=True)
class Policy:
    tenant: str
    version: int
    rejected_days: int
    superseded_days: int
    obsolete_days: int


@dataclass(frozen=True)
class Revision:
    tenant: str
    family: str
    revision: int
    record: str
    author: str
    content_ref: str
    created_date: date
    last_date: date
    state: str
    version: int
    hold: str


@dataclass(frozen=True)
class Decision:
    record: str
    status: str


@dataclass(frozen=True)
class Plan:
    tenant: str
    policy_version: int
    as_of: date
    decisions: tuple[Decision, ...]
    digest: str
    automatic_deletion: bool = False
    metadata_deletion: bool = False
    receipt_deletion: bool = False
    production: bool = False


def _integer(value, low, high):
    return type(value) is int and low <= value <= high


def _date(value):
    return type(value) is date and date(2000, 1, 1) <= value <= date(2100, 12, 31)


def _matches(value, pattern):
    return type(value) is str and re.fullmatch(pattern, value) is not None


def plan_retention(policy: Policy, as_of: date, inventory: tuple[Revision, ...],
                   *, inventory_complete: bool, review_authorized: bool) -> Plan:
    """Validate a tenant-scoped snapshot and flag candidates for human review only.

    Completeness and review authorization are trusted caller assertions, not
    authenticated facts. No I/O or deletion capabilities exist in this module.
    """
    if (type(policy) is not Policy or type(policy.tenant) is not str
            or policy.tenant not in TENANTS or not _integer(policy.version, 1, 999999999)
            or not all(_integer(n, 1, 36500) for n in
                       (policy.rejected_days, policy.superseded_days, policy.obsolete_days))
            or not _date(as_of) or type(inventory) is not tuple
            or not 1 <= len(inventory) <= LIMIT
            or type(inventory_complete) is not bool or type(review_authorized) is not bool):
        raise Unavailable()
    periods = dict(zip(TERMINAL, (policy.rejected_days, policy.superseded_days,
                                  policy.obsolete_days)))
    families, refs, records = {}, {}, set()
    for r in inventory:
        if (type(r) is not Revision or type(r.tenant) is not str or r.tenant != policy.tenant
                or not _matches(r.family, r"DEMO-D-[a-f0-9]{32}")
                or not _matches(r.record, r"DEMO-R-[a-f0-9]{32}")
                or not _matches(r.author, r"DEMO-[A-Z0-9][A-Z0-9-]{0,23}")
                or not _matches(r.content_ref, r"DEMO-C-[a-f0-9]{32}")
                or not _integer(r.revision, 1, 10000)
                or not _date(r.created_date) or not _date(r.last_date)
                or not r.created_date <= r.last_date <= as_of
                or type(r.state) is not str or r.state not in VERSIONS
                or type(r.version) is not int or r.version != VERSIONS[r.state]
                or type(r.hold) is not str or r.hold not in ("clear", "active", "unknown")
                or r.record in records):
            raise Unavailable()
        records.add(r.record)
        families.setdefault(r.family, []).append(r)
        refs.setdefault(r.content_ref, []).append(r)
    for rows in families.values():
        rows.sort(key=lambda r: r.revision)
        if ([r.revision for r in rows] != list(range(1, len(rows) + 1))
                or any(sum(r.state == s for r in rows) > 1 for s in ("rascunho", "vigente"))
                or any(r.state == "rascunho" for r in rows[:-1])
                or any(a.created_date > b.created_date for a, b in zip(rows, rows[1:]))):
            raise Unavailable()

    def status(r):
        if r.state not in TERMINAL:
            return "retained_active"
        if r.hold != "clear":
            return "retained_hold"
        if (as_of - r.last_date).days < periods[r.state]:
            return "retained_period"
        if not inventory_complete:
            return "retained_incomplete"
        if not review_authorized:
            return "retained_unauthorized"
        return "eligible_for_manual_review"

    eligible = "eligible_for_manual_review"
    base = {r.record: status(r) for r in inventory}
    decisions = []
    for r in sorted(inventory, key=lambda r: r.record):
        s = base[r.record]
        if s == eligible and any(base[x.record] != eligible for x in refs[r.content_ref]):
            s = "retained_shared"
        decisions.append(Decision(r.record, s))
    data = {"policy": asdict(policy), "as_of": as_of.isoformat(),
            "inventory_complete": inventory_complete, "review_authorized": review_authorized,
            "inventory": [{**asdict(r), "created_date": r.created_date.isoformat(),
                           "last_date": r.last_date.isoformat()}
                          for r in sorted(inventory, key=lambda r: r.record)],
            "decisions": [asdict(d) for d in decisions],
            "automatic_deletion": False, "metadata_deletion": False,
            "receipt_deletion": False, "production": False}
    digest = hashlib.sha256(b"QualityRPA/IND34-C1/v1\0" +
                            json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    return Plan(policy.tenant, policy.version, as_of, tuple(decisions), digest)
