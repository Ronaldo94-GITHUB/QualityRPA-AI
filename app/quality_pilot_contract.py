"""IND32-A: offline inventory of requirements; never authenticates or dispatches.

All referenced URLs are legacy inventory only, not a runtime allowlist.
The existing boundary continues denying them in identity pilot modes.
"""
from dataclasses import dataclass
from hashlib import sha256
import json

from app.rbac_policy import LEGACY_ROUTES, RBAC_ROLES, allowed_actions

MODULES_IN_SCOPE = frozenset(("nao-conformidades", "auditorias-qualidade"))
COMMON = ("authenticated_mfa", "active_tenant", "explicit_module_grant",
          "server_derived_actor_and_tenant", "tenant_scoped_storage", "bounded_input")
READ = ("tenant_scoped_read", "data_minimization")
WRITE = ("atomic_audit", "idempotency_key", "state_version", "no_external_effect")
REVIEW = ("independent_reviewer", "explicit_human_decision")


@dataclass(frozen=True)
class Operation:
    module: str
    method: str
    path: str
    command: str | None
    action: str
    states: tuple[str, ...]
    requirements: tuple[str, ...]


# State and ownership requirements derive from legacy domain contracts;
# the listed checks are requirements for future implementation, not proof.
_READ = (
    "/nao-conformidades", "/api/v3/nc", "/api/v3/nc/detalhes",
    "/api/v3/nc/ferramentas", "/api/v3/nc/historico", "/api/v3/nc/indicadores",
    "/auditorias-qualidade", "/api/v3/sgq/auditorias",
    "/api/v3/sgq/auditorias/detalhes", "/api/v3/sgq/documentos",
    "/api/v3/sgq/historico", "/api/v3/sgq/indicadores",
)
_WRITE = (
    ("/api/v3/nc", None, "criar", ("absent",), ()),
    ("/api/v3/nc/investigacoes", None, "criar", ("aberta",), ("investigator_not_reporter",)),
    ("/api/v3/nc/acoes", None, "criar", ("plano_acao",), ("bounded_actions",)),
    ("/api/v3/nc/acoes/conclusoes", None, "enviar", ("em_execucao",), ("assigned_action_owner", "completion_evidence")),
    ("/api/v3/nc/transicoes", "aprovar_plano", "revisar", ("plano_acao",), ("corrective_and_preventive_actions",)),
    ("/api/v3/nc/transicoes", "enviar_verificacao", "enviar", ("em_execucao",), ("all_actions_complete",)),
    ("/api/v3/nc/transicoes", "verificar", "revisar", ("verificacao",), ("verifier_not_plan_approver", "sample_at_least_baseline", "exact_ppm_comparison")),
    ("/api/v3/nc/transicoes", "cancelar", "revisar", ("aberta", "plano_acao", "em_execucao", "verificacao"), ("cancellation_evidence",)),
    ("/api/v3/sgq/documentos", None, "criar", ("absent",), ("revision_sequence",)),
    ("/api/v3/sgq/documentos/decisoes", "aprovar", "revisar", ("rascunho",), ("author_not_reviewer",)),
    ("/api/v3/sgq/documentos/decisoes", "rejeitar", "revisar", ("rascunho",), ("author_not_reviewer",)),
    ("/api/v3/sgq/documentos/decisoes", "tornar_obsoleta", "revisar", ("vigente",), ("author_not_reviewer",)),
    ("/api/v3/sgq/auditorias", None, "criar", ("absent",), ("current_document_same_tenant",)),
    ("/api/v3/sgq/auditorias/inspecoes", None, "enviar", ("planejada",), ("assigned_auditor", "nc_reference_same_tenant", "complete_checklist")),
    ("/api/v3/sgq/auditorias/decisoes", "aprovar_relatorio", "revisar", ("em_revisao",), ("auditor_not_reviewer",)),
    ("/api/v3/sgq/auditorias/decisoes", "rejeitar_relatorio", "revisar", ("em_revisao",), ("auditor_not_reviewer",)),
    ("/api/v3/sgq/auditorias/decisoes", "cancelar", "revisar", ("planejada", "em_revisao"), ("auditor_not_reviewer", "cancellation_evidence")),
)


def catalog():
    routes = {k: v for k, v in LEGACY_ROUTES.items() if v in MODULES_IN_SCOPE}
    rows = []
    for path in _READ:
        module = routes.get(("GET", path))
        if module is None:
            raise RuntimeError("PILOT_ROUTE_INVENTORY_DRIFT")
        rows.append(Operation(module, "GET", path, None, "ler", (), COMMON + READ))
    for path, command, action, states, checks in _WRITE:
        module = routes.get(("POST", path))
        if module is None:
            raise RuntimeError("PILOT_ROUTE_INVENTORY_DRIFT")
        requirements = COMMON + WRITE + (REVIEW if action == "revisar" else ()) + checks
        rows.append(Operation(module, "POST", path, command, action, states, requirements))
    keys = [(r.method, r.path, r.command) for r in rows]
    if (len(keys) != len(set(keys)) or {(r.method, r.path) for r in rows} != set(routes)
            or any(len(set(r.requirements)) != len(r.requirements) for r in rows)):
        raise RuntimeError("PILOT_ROUTE_INVENTORY_DRIFT")
    return tuple(sorted(rows, key=lambda r: (r.method, r.path, r.command or "")))


def lookup(method, path, command=None):
    """Exact match; no path normalization, wildcard, or default command."""
    for item in catalog():
        if (method, path, command) == (item.method, item.path, item.command):
            return item
    raise ValueError("PILOT_OPERATION_UNCLASSIFIED")


def role_candidates(operation):
    """Role compatibility only, not an authorization decision or grant."""
    if not isinstance(operation, Operation) or operation not in catalog():
        raise ValueError("PILOT_OPERATION_UNCLASSIFIED")
    return tuple(sorted(role for role in RBAC_ROLES
                        if operation.action in allowed_actions(role, operation.module)))


def summary():
    """Stable inventory digest for a future independently reviewed design."""
    from dataclasses import asdict
    rows = catalog()
    payload = json.dumps([asdict(r) for r in rows], ensure_ascii=True,
                         sort_keys=True, separators=(",", ":"))
    return {"modules": len(MODULES_IN_SCOPE),
            "legacy_routes": len({(r.method, r.path) for r in rows}),
            "operations": len(rows),
            "review_operations": sum(r.action == "revisar" for r in rows),
            "contract_sha256": sha256(payload.encode("utf-8")).hexdigest(),
            "status": "DESIGN_ONLY", "runtime_authorization": "NOT_IMPLEMENTED",
            "staging_deployment": "BLOCKED", "production_promotion": "BLOCKED"}
