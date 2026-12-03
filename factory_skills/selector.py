"""Deterministic skill selection. No model takes part in any decision.

Inputs: Project Contract, Specification Contract (both validated by
factory_governance), agent role, phase, optional client skills config and
optional governance task state. Output: factory.skills-selection/v1 with
versions, hashes and a reason for every selected and rejected skill.

Rules:
- Only the role/phase pairs in policy.PHASE_OF_ROLE are accepted. When a
  governance task state is given, the phase must be the one that state calls for.
- Mandatory skills that are unavailable (not approved, missing capability,
  not deliverable by the agent's adapter, disabled by the client) or that do
  not fit the budget block selection. They are never truncated or silently dropped.
- Optional skills are taken by priority (high first, then id). Once one does
  not fit the budget, every lower-priority optional is dropped too, so a
  lower-priority skill is never kept while a higher-priority one is dropped.
- A dependency of a selected skill is selected with it; a conflict drops the
  lower-priority optional skill.

A selection is never authoritative on its own. verify_selection() recomputes it
from trusted inputs and requires an exact match.
"""

from typing import Any

from factory_governance.canonical import canonical_bytes, digest
from factory_governance.project import validate_project
from factory_governance.schema import (
    DIGEST, IDENT, SHA256_HEX, Bool, Const, Int, List, Nullable, Obj, Str, validate,
)
from factory_governance.spec import validate_spec
from factory_skills import SkillsError
from factory_skills.policy import (
    ADAPTER_OF_PROVIDER, DELIVERIES, DELIVERY_REQUIRED, PHASE_OF_ROLE, PHASE_OF_STATE,
    PHASES, SKILL_ROLES, SKILLS_POLICY, skills_policy_digest,
)
from factory_skills.registry import SEMVER, SKILL_ID, Registry, thaw

SELECTION_SCHEMA_VERSION = "factory.skills-selection/v1"
CONFIG_SCHEMA_VERSION = "factory.skills-config/v1"

CONFIG_SCHEMA = Obj({
    "schema_version": (Const(CONFIG_SCHEMA_VERSION), True),
    "project_id": (Str(pattern=IDENT), True),
    "disable": (List(Str(pattern=SKILL_ID, max_len=64), max_items=64), True),
    "budget_bytes": (Obj({r: (Int(1, 1_000_000), False) for r in SKILL_ROLES}), False),
})

_SELECTED = Obj({
    "id": (Str(pattern=SKILL_ID, max_len=64), True),
    "version": (Str(pattern=SEMVER), True),
    "mandatory": (Bool(), True),
    "priority": (Int(0, 100), True),
    "bytes": (Int(0, 1_000_000), True),
    "delivery": (List(Str(enum=DELIVERIES), min_items=1), True),
    "files": (List(Obj({
        "path": (Str(max_len=200), True),
        "sha256": (Str(pattern=SHA256_HEX), True),
        "bytes": (Int(1, 1_000_000), True),
    }), min_items=1, unique_key="path"), True),
    "reason": (Str(max_len=300), True),
})

SELECTION_SCHEMA = Obj({
    "schema_version": (Const(SELECTION_SCHEMA_VERSION), True),
    "registry_digest": (Str(pattern=DIGEST), True),
    "registry_trust": (Str(enum=("approved", "offline-candidate")), True),
    "skills_policy_digest": (Str(pattern=DIGEST), True),
    "project_id": (Str(pattern=IDENT), True),
    "project_digest": (Str(pattern=DIGEST), True),
    "spec_id": (Nullable(Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$")), True),
    "spec_digest": (Nullable(Str(pattern=DIGEST)), True),
    "task_state": (Nullable(Str(enum=tuple(PHASE_OF_STATE))), True),
    "role": (Str(enum=SKILL_ROLES), True),
    "agent": (Obj({
        "identity": (Str(pattern=IDENT), True),
        "provider": (Str(pattern=IDENT), True),
        "model": (Str(pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]{0,80}$"), True),
    }), True),
    "adapter": (Str(enum=tuple(DELIVERY_REQUIRED) + ("none",)), True),
    "phase": (Str(enum=PHASES), True),
    "profile": (Str(enum=("standard", "business", "critical")), True),
    "language": (Str(pattern=IDENT), True),
    "risk_tags": (List(Str(max_len=40), max_items=16), True),
    "budget": (Obj({
        "unit": (Const("utf8_bytes"), True),
        "limit": (Int(1, 1_000_000), True),
        "selected_bytes": (Int(0, 1_000_000), True),
    }), True),
    "selected": (List(_SELECTED, max_items=64, unique_key="id"), True),
    "rejected": (List(Obj({
        "id": (Str(pattern=SKILL_ID, max_len=64), True),
        "version": (Str(pattern=SEMVER), True),
        "reason": (Str(max_len=300), True),
    }), max_items=64, unique_key="id"), True),
    "selection_digest": (Str(pattern=DIGEST), True),
})


def risk_tags(spec: dict[str, Any] | None) -> list[str]:
    if spec is None:
        return []
    tags = [f"category:{spec['category']}"]
    if spec["security_requirements"]:
        tags.append("security_requirements")
    if spec["risks"]:
        tags.append("risks")
    if spec["rollback"]["required"]:
        tags.append("rollback")
    return sorted(tags)


def _matches(cond: Any, role: str, phase: str, profile: str, tags: list[str]) -> bool:
    return (role in cond.get("roles", (role,)) and phase in cond.get("phases", (phase,))
            and profile in cond.get("profiles", (profile,))
            and ("risks_any" not in cond or bool(set(cond["risks_any"]) & set(tags))))


def _deliverable(adapter: str, delivery: Any, mandatory: bool) -> str | None:
    rules = DELIVERY_REQUIRED.get(adapter)
    if rules is None:
        return f"no adapter for this agent ({adapter})"
    missing = [d for d in rules["mandatory" if mandatory else "optional"] if d not in delivery]
    return f"adapter {adapter} cannot deliver it: missing delivery {missing}" if missing else None


def _check_config(config: dict[str, Any] | None, project: dict[str, Any], registry: Registry) -> dict[str, Any]:
    if config is None:
        return {"disable": [], "budget_bytes": {}}
    errors = validate(CONFIG_SCHEMA, config)
    if errors:
        raise SkillsError("skills config invalid", errors)
    if config["project_id"] != project["project"]["id"]:
        errors.append("project_id does not match the Project Contract")
    for sid in config["disable"]:
        if sid not in registry.skills:
            errors.append(f"disable: unknown skill {sid}")
    for role, value in config.get("budget_bytes", {}).items():
        if value > SKILLS_POLICY["role_budget_bytes"][role]:
            errors.append(f"budget_bytes.{role}: cannot exceed the Core budget "
                          f"{SKILLS_POLICY['role_budget_bytes'][role]}")
    if errors:
        raise SkillsError("skills config refused", errors)
    return config


def check_role_phase(role: str, phase: str, task_state: str | None = None) -> None:
    if role == "executor":
        raise SkillsError("the executor is a deterministic tool and receives no skills")
    if role not in SKILL_ROLES:
        raise SkillsError("unknown role", [role])
    if phase not in PHASES:
        raise SkillsError("unknown phase", [phase])
    if PHASE_OF_ROLE[role] != phase:
        raise SkillsError("role/phase combination not allowed", [f"{role} acts only in {PHASE_OF_ROLE[role]}"])
    if task_state is not None:
        if task_state not in PHASE_OF_STATE:
            raise SkillsError("no agent acts in this governance state", [task_state])
        if PHASE_OF_STATE[task_state] != phase:
            raise SkillsError("phase does not match the governance state",
                              [f"{task_state} calls for {PHASE_OF_STATE[task_state]}"])


def select_skills(registry: Registry, project: dict[str, Any], spec: dict[str, Any] | None,
                  role: str, phase: str, config: dict[str, Any] | None = None,
                  task_state: str | None = None) -> dict[str, Any]:
    registry.verify_integrity()
    validate_project(project)
    check_role_phase(role, phase, task_state)
    if spec is None and phase != "specification":
        raise SkillsError("a validated specification is required outside the specification phase")
    spec_digest = validate_spec(spec, project) if spec is not None else None
    cfg = _check_config(config, project, registry)

    agent = next(a for a in project["agents"] if a["role"] == role)
    adapter = ADAPTER_OF_PROVIDER.get(agent["provider"], "none")
    profile = spec["profile"] if spec is not None else project["profile"]
    language = project["language"]
    tags = risk_tags(spec)
    grants = set(SKILLS_POLICY["role_capabilities"][role])
    budget = cfg.get("budget_bytes", {}).get(role, SKILLS_POLICY["role_budget_bytes"][role])

    rejected: dict[str, str] = {}
    mandatory: dict[str, str] = {}
    optional: dict[str, str] = {}
    errors: list[str] = []
    for sid in sorted(registry.skills):
        e = registry.skills[sid].entry
        scope_miss = next((f"{label} {value} not in skill scope" for label, value, allowed in (
            ("role", role, e["roles"]), ("phase", phase, e["phases"]), ("profile", profile, e["profiles"]),
        ) if value not in allowed), None)
        if scope_miss is None and "any" not in e["languages"] and language not in e["languages"]:
            scope_miss = f"language {language} not in skill scope"
        if scope_miss:
            rejected[sid] = scope_miss
            continue
        is_mandatory = any(_matches(c, role, phase, profile, tags) for c in e["mandatory"])
        missing_caps = sorted(set(e["capabilities"]) - grants)
        gate = None
        if e["approval"]["state"] != "approved":
            gate = f"approval state is {e['approval']['state']}"
        elif missing_caps:
            gate = f"capabilities not granted to {role}: {missing_caps}"
        elif _deliverable(adapter, e["delivery"], is_mandatory):
            gate = _deliverable(adapter, e["delivery"], is_mandatory)
        elif sid in cfg["disable"]:
            gate = "disabled by project config"
        if gate and is_mandatory:
            errors.append(f"{sid}: mandatory skill unavailable: {gate}")
        elif gate:
            rejected[sid] = gate
        elif is_mandatory:
            mandatory[sid] = "mandatory for this role, phase, profile and risk"
        else:
            optional[sid] = "optional"
    if errors:
        raise SkillsError("mandatory skills unavailable", errors)

    # Dependencies of mandatory skills become mandatory; unavailable ones block.
    changed = True
    while changed:
        changed = False
        for sid in sorted(mandatory):
            for dep in registry.skills[sid].entry["requires"]:
                if dep in mandatory:
                    continue
                if dep not in optional or _deliverable(adapter, registry.skills[dep].entry["delivery"], True):
                    reason = rejected.get(dep) or _deliverable(adapter, registry.skills[dep].entry["delivery"], True)
                    errors.append(f"{sid}: required dependency {dep} unavailable: {reason}")
                    continue
                mandatory[dep] = f"required by mandatory skill {sid}"
                del optional[dep]
                changed = True
    if errors:
        raise SkillsError("mandatory skills unavailable", sorted(set(errors)))
    for sid in sorted(mandatory):
        for other in registry.skills[sid].entry["conflicts"]:
            if other in mandatory:
                errors.append(f"{sid} conflicts with {other}")
    if errors:
        raise SkillsError("mandatory skills conflict", sorted(set(errors)))

    size = {sid: registry.skills[sid].size for sid in registry.skills}
    used = sum(size[s] for s in mandatory)
    if used > budget:
        raise SkillsError("mandatory skills exceed the context budget; nothing is truncated",
                          [f"{used} > {budget} utf8_bytes", f"mandatory: {sorted(mandatory)}"])

    selected = dict(mandatory)
    stop_reason = None
    for sid in sorted(optional, key=lambda s: (-registry.skills[s].entry["priority"], s)):
        if sid in selected:
            continue
        if stop_reason:
            rejected[sid] = stop_reason
            continue
        group, pending, problem = [], [sid], None
        while pending and problem is None:
            cur = pending.pop(0)
            if cur in selected or cur in group:
                continue
            if cur not in optional:
                problem = f"dependency {cur} unavailable"
                break
            group.append(cur)
            pending.extend(registry.skills[cur].entry["requires"])
        if problem is None:
            clash = sorted({c for g in group for c in registry.skills[g].entry["conflicts"]
                            if c in selected or c in group})
            if clash:
                problem = f"conflicts with selected {clash}"
        if problem:
            rejected[sid] = problem
            continue
        need = sum(size[g] for g in group)
        if used + need > budget:
            rejected[sid] = f"context budget: needs {need}, {budget - used} utf8_bytes left"
            stop_reason = f"context budget: dropped after higher-priority {sid}"
            continue
        used += need
        for g in group:
            selected[g] = "optional" if g == sid else f"optional, required by {sid}"
            optional.pop(g, None)
            rejected.pop(g, None)

    def ref(sid: str) -> dict[str, Any]:
        e = registry.skills[sid].entry
        return {
            "id": sid, "version": e["version"], "mandatory": sid in mandatory, "priority": e["priority"],
            "bytes": size[sid], "delivery": list(e["delivery"]),
            "files": thaw(e["files"]), "reason": selected[sid],
        }

    order = sorted(selected, key=lambda s: (s not in mandatory, -registry.skills[s].entry["priority"], s))
    result = {
        "schema_version": SELECTION_SCHEMA_VERSION,
        "registry_digest": registry.digest,
        "registry_trust": registry.trust,
        "skills_policy_digest": skills_policy_digest(),
        "project_id": project["project"]["id"],
        "project_digest": digest(project),
        "spec_id": spec["spec_id"] if spec is not None else None,
        "spec_digest": spec_digest,
        "task_state": task_state,
        "role": role,
        "agent": {"identity": agent["identity"], "provider": agent["provider"], "model": agent["model"]},
        "adapter": adapter,
        "phase": phase,
        "profile": profile,
        "language": language,
        "risk_tags": tags,
        "budget": {"unit": "utf8_bytes", "limit": budget, "selected_bytes": used},
        "selected": [ref(s) for s in order],
        "rejected": [{"id": s, "version": registry.skills[s].version, "reason": rejected[s]}
                     for s in sorted(rejected)],
    }
    result["selection_digest"] = digest(result)
    return result


def verify_selection(registry: Registry, selection: Any, project: dict[str, Any], spec: dict[str, Any] | None,
                     role: str, phase: str, config: dict[str, Any] | None = None,
                     task_state: str | None = None) -> list[str]:
    """Errors unless the selection equals the one recomputed from trusted inputs.

    Nothing inside the candidate selection is used as authority: role, phase,
    project, spec, config and task state come from the caller.
    """
    errors = validate(SELECTION_SCHEMA, selection)
    if errors:
        return ["selection schema invalid"] + errors
    try:
        expected = select_skills(registry, project, spec, role, phase, config, task_state)
    except SkillsError as exc:
        return [f"selection cannot be recomputed: {exc}"]
    if canonical_bytes(selection) == canonical_bytes(expected):
        return []
    diffs = sorted(k for k in expected if canonical_bytes(expected[k]) != canonical_bytes(selection.get(k)))
    return [f"selection differs from the recomputed selection in: {diffs}"]
