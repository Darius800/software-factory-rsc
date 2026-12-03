"""Project Contract (factory.project/v1): one per client repository."""

from typing import Any

from factory_governance import GovernanceError
from factory_governance.policy import (
    CORE_POLICY, PROFILES, VALIDATION_KINDS, path_is_safe,
)
from factory_governance.schema import (
    IDENT, LOGIN, REPO, Bool, Const, Int, List, Obj, Str, validate,
)

SCHEMA_VERSION = "factory.project/v1"
LANGUAGES = ("python", "javascript", "typescript", "java", "php", "undecided")
ADAPTERS = ("python", "javascript", "typescript", "java", "php", "none")
ROLES = ("architect", "tester", "developer", "reviewer", "auditor", "executor")
MODEL_ROLES = ("tester", "developer", "reviewer", "auditor")
REQUIRED_ROLES = ("architect", "tester", "developer", "reviewer", "auditor", "executor")

_AGENT = Obj({
    "role": (Str(enum=ROLES), True),
    "identity": (Str(pattern=IDENT), True),
    "kind": (Str(enum=("model", "tool", "human")), True),
    "provider": (Str(pattern=IDENT), True),
    "model": (Str(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$"), True),
    "model_family": (Str(pattern=IDENT), True),
})

PROJECT_SCHEMA = Obj({
    "schema_version": (Const(SCHEMA_VERSION), True),
    "project": (Obj({
        "id": (Str(pattern=IDENT), True),
        "name": (Str(max_len=120), True),
    }), True),
    "repository": (Str(pattern=REPO), True),
    "authorized_branch": (Str(pattern=r"^[A-Za-z0-9._/-]{1,100}$"), True),
    "profile": (Str(enum=PROFILES), True),
    "language": (Str(enum=LANGUAGES), True),
    "adapter": (Str(enum=ADAPTERS), True),
    "protected_paths": (List(Str(max_len=200), min_items=1), True),
    "agents": (List(_AGENT, min_items=len(REQUIRED_ROLES), unique_key="identity"), True),
    "required_validations": (List(Str(enum=VALIDATION_KINDS), min_items=1), True),
    "max_rework": (Int(0, 100), True),
    "budget": (Obj({
        "max_runs_per_day": (Int(1, 10_000), True),
        "max_minutes_per_run": (Int(1, 10_000), True),
        "max_agent_invocations_per_task": (Int(1, 10_000), True),
        "max_output_tokens_per_invocation": (Int(1, 10_000_000), False),
    }), True),
    "human_approval": (Obj({
        "approvers": (List(Str(pattern=LOGIN), min_items=1), True),
        "min_approvals": (Int(1, 10), True),
        "require_codeowner": (Bool(), True),
    }), True),
    "auto_merge": (Bool(), True),
})


def _role_errors(project: dict[str, Any]) -> list[str]:
    errors = []
    agents = project["agents"]
    by_role: dict[str, list[dict]] = {}
    for a in agents:
        by_role.setdefault(a["role"], []).append(a)
    for role in REQUIRED_ROLES:
        if len(by_role.get(role, [])) != 1:
            errors.append(f"agents: exactly one {role} required")
    for role, items in by_role.items():
        if role not in REQUIRED_ROLES and len(items) > 1:
            errors.append(f"agents: at most one {role}")
    for a in agents:
        if a["role"] in MODEL_ROLES and a["kind"] != "model":
            errors.append(f"agents: {a['role']} must be kind 'model'")
        if a["role"] == "executor" and (a["kind"] != "tool" or a["provider"] != "deterministic"):
            errors.append("agents: executor must be kind 'tool' with provider 'deterministic'")
        if a["kind"] == "human" and a["role"] != "architect":
            errors.append(f"agents: role {a['role']} cannot be held by a human entry")
    if errors:
        return errors
    dev = by_role["developer"][0]
    family_required = CORE_POLICY["distinct_model_family_required"][project["profile"]]
    for role in ("tester", "reviewer", "auditor"):
        other = by_role[role][0]
        if other["model"] == dev["model"]:
            errors.append(f"agents: {role} must use a model distinct from the developer")
        if family_required and other["model_family"] == dev["model_family"]:
            errors.append(f"agents: {role} must use a model family distinct from the developer")
    agent_ids = {a["identity"] for a in agents}
    for login in project["human_approval"]["approvers"]:
        if login.lower() in agent_ids:
            errors.append(f"human_approval: approver {login} collides with an agent identity")
    return errors


def _minimum_errors(project: dict[str, Any]) -> list[str]:
    """The client contract may only strengthen Core minimums."""
    errors = []
    profile = project["profile"]
    missing = [p for p in CORE_POLICY["protected_paths"] if p not in project["protected_paths"]]
    if missing:
        errors.append(f"protected_paths: removes Core minimum {missing}")
    for p in project["protected_paths"]:
        if not path_is_safe(p):
            errors.append(f"protected_paths: unsafe pattern {p!r}")
    req = CORE_POLICY["required_validations"][profile]
    dropped = [v for v in req if v not in project["required_validations"]]
    if dropped:
        errors.append(f"required_validations: removes Core minimum {dropped}")
    if project["max_rework"] > CORE_POLICY["absolute_max_rework"]:
        errors.append(f"max_rework: exceeds Core maximum {CORE_POLICY['absolute_max_rework']}")
    for key, cap in CORE_POLICY["budget_caps"].items():
        if project["budget"][key] > cap:
            errors.append(f"budget.{key}: exceeds Core cap {cap}")
    ha = project["human_approval"]
    if ha["min_approvals"] < CORE_POLICY["min_human_approvals"][profile]:
        errors.append("human_approval.min_approvals: below Core minimum")
    if ha["min_approvals"] > len(ha["approvers"]):
        errors.append("human_approval.min_approvals: more than declared approvers")
    if CORE_POLICY["require_codeowner"][profile] and not ha["require_codeowner"]:
        errors.append("human_approval.require_codeowner: required by profile")
    if project["auto_merge"] is not CORE_POLICY["auto_merge_allowed"]:
        errors.append("auto_merge: must be false (advisory merge only)")
    if (project["language"] == "undecided") != (project["adapter"] == "none"):
        errors.append("adapter: 'none' only with language 'undecided'")
    elif project["adapter"] not in ("none", project["language"]):
        errors.append("adapter: must match language")
    return errors


def validate_project(project: Any) -> dict[str, Any]:
    errors = validate(PROJECT_SCHEMA, project)
    if errors:
        raise GovernanceError("invalid project contract", errors)
    errors = _minimum_errors(project) + _role_errors(project)
    if errors:
        raise GovernanceError("project contract weakens or violates Core policy", errors)
    return project


def agent_for_role(project: dict[str, Any], role: str) -> dict[str, Any]:
    for a in project["agents"]:
        if a["role"] == role:
            return a
    raise GovernanceError("no agent for role", [role])
