"""Specification Contract (factory.spec/v1).

The approved spec is the source of truth of a task. Its digest is computed
over the whole canonical document (canonical.digest) and is NOT stored inside
the spec (that would be circular). Authorizations and evidence carry it, so
any change to scope, criteria or any other field invalidates prior approvals.
"""

import re
from typing import Any

from factory_governance import GovernanceError
from factory_governance.canonical import canonical_bytes, digest
from factory_governance.policy import PROFILES, path_is_safe, profile_rank, scope_conflicts
from factory_governance.schema import IDENT, REPO, SHA40, Bool, Const, Int, JsonArray, List, Nullable, Obj, Str, validate

SCHEMA_VERSION = "factory.spec/v1"
MAX_CANONICAL_BYTES = 16_384
CATEGORIES = ("feature", "bugfix", "security", "refactor", "performance", "docs", "chore")
PRIORITIES = ("P0", "P1", "P2", "P3")
_AMBIGUOUS = re.compile(r"\b(TBD|TODO|FIXME|XXX)\b|\?\?|\betc\.?$", re.IGNORECASE)


def _item(prefix: str, extra: dict | None = None) -> Obj:
    fields = {"id": (Str(pattern=rf"^{prefix}-[1-9][0-9]{{0,3}}$"), True), "text": (Str(), True)}
    fields.update(extra or {})
    return Obj(fields)


SPEC_SCHEMA = Obj({
    "schema_version": (Const(SCHEMA_VERSION), True),
    "spec_id": (Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$"), True),
    "title": (Str(max_len=160), True),
    "source_issue": (Obj({
        "repository": (Str(pattern=REPO), True),
        "number": (Int(1), True),
    }), True),
    "repository": (Str(pattern=REPO), True),
    "base_branch": (Str(pattern=r"^[A-Za-z0-9._/-]{1,100}$"), True),
    "base_sha": (Str(pattern=SHA40), True),
    "profile": (Str(enum=PROFILES), True),
    "category": (Str(enum=CATEGORIES), True),
    "priority": (Str(enum=PRIORITIES), True),
    "objective": (Str(max_len=2000), True),
    "requirements": (Obj({
        "functional": (List(_item("REQ"), min_items=1, unique_key="id"), True),
        "non_functional": (List(_item("NFR"), unique_key="id"), True),
    }), True),
    "scope": (Obj({
        "write": (List(Str(max_len=200), min_items=1), True),
        "read": (List(Str(max_len=200)), True),
    }), True),
    "exclusions": (List(Str(), min_items=1), True),
    "constraints": (List(Str(), min_items=1), True),
    "oracle_target": (Obj({
        "module": (Str(max_len=200), True),
        "function": (Str(pattern=r"^[A-Za-z][A-Za-z0-9_]{0,63}$"), True),
        "mode": (Str(enum=("new_module", "new_function", "existing_function")), True),
    }), False),
    "coverage_contract": (Obj({
        "metric": (Const("python-oracle-body-lines/v1"), True),
        "minimum_percent": (Int(80, 100), True),
    }), False),
    "acceptance_criteria": (List(Obj({
        "id": (Str(pattern=r"^AC-[1-9][0-9]{0,3}$"), True),
        "requirement": (Str(pattern=r"^(REQ|NFR)-[1-9][0-9]{0,3}$"), True),
        "given": (Str(), True),
        "when": (Str(), True),
        "then": (Str(), True),
        # Literal call arguments of the target function for this criterion. When present the
        # Tester must copy them exactly into every oracle case of the criterion; [] is a
        # legitimate zero-argument call.
        "args": (JsonArray(), False),
    }), min_items=1, unique_key="id"), True),
    "security_requirements": (List(_item("SEC"), min_items=1, unique_key="id"), True),
    "test_plan": (Obj({
        "strategy": (Str(), True),
        "cases": (List(Obj({
            "acceptance_criterion": (Str(pattern=r"^AC-[1-9][0-9]{0,3}$"), True),
            "level": (Str(enum=("unit", "integration", "e2e")), True),
            "description": (Str(), True),
        }), min_items=1), True),
    }), True),
    "dependencies": (List(Str()), True),
    "risks": (List(_item("RISK", {"mitigation": (Str(), True)}), unique_key="id"), True),
    "rollback": (Obj({
        "required": (Bool(), True),
        "plan": (Nullable(Str()), True),
    }), True),
    "agents": (Obj({
        "architect": (Str(pattern=IDENT), True),
        "tester": (Str(pattern=IDENT), True),
        "developer": (Str(pattern=IDENT), True),
        "reviewer": (Str(pattern=IDENT), True),
        "auditor": (Str(pattern=IDENT), True),
    }), True),
})


# The approved ASDD skill describes the draft schema only. Execution controls
# are supplied by the supervisor and bound into the final human-approved digest.
OWNER_EXECUTION_FIELDS = frozenset({"oracle_target", "coverage_contract"})
DRAFT_SPEC_SCHEMA = Obj({k: v for k, v in SPEC_SCHEMA.fields.items() if k not in OWNER_EXECUTION_FIELDS})


def spec_digest(spec: dict[str, Any]) -> str:
    return digest(spec)


def scope_fingerprint(spec: dict[str, Any]) -> str:
    """Digest of the authorization-relevant parts (scope, exclusions, requirements, criteria)."""
    fields = {k: spec[k] for k in ("scope", "exclusions", "requirements", "acceptance_criteria")}
    fields.update({key: spec[key] for key in OWNER_EXECUTION_FIELDS if key in spec})
    return digest(fields)


def _ambiguity_errors(spec: dict[str, Any]) -> list[str]:
    texts = [("objective", spec["objective"])]
    texts += [(f"requirements.{r['id']}", r["text"])
              for group in spec["requirements"].values() for r in group]
    for ac in spec["acceptance_criteria"]:
        texts += [(f"acceptance_criteria.{ac['id']}.{k}", ac[k]) for k in ("given", "when", "then")]
    texts += [("exclusions", e) for e in spec["exclusions"]]
    return [f"{where}: ambiguous placeholder text" for where, t in texts if _AMBIGUOUS.search(t)]


def _semantic_errors(spec: dict[str, Any], project: dict[str, Any]) -> list[str]:
    errors = []
    if spec["repository"] != project["repository"]:
        errors.append("repository: does not match project contract")
    if spec["source_issue"]["repository"] != project["repository"]:
        errors.append("source_issue.repository: does not match project contract")
    if spec["base_branch"] != project["authorized_branch"]:
        errors.append("base_branch: not the authorized branch")
    if profile_rank(spec["profile"]) < profile_rank(project["profile"]):
        errors.append("profile: below project profile")
    req_ids = [r["id"] for g in spec["requirements"].values() for r in g]
    ac_ids = [ac["id"] for ac in spec["acceptance_criteria"]]
    for ac in spec["acceptance_criteria"]:
        if ac["requirement"] not in req_ids:
            errors.append(f"acceptance_criteria.{ac['id']}: unknown requirement {ac['requirement']}")
    covered = {ac["requirement"] for ac in spec["acceptance_criteria"]}
    for rid in req_ids:
        if rid not in covered:
            errors.append(f"requirements.{rid}: no acceptance criterion")
    declared = [ac["id"] for ac in spec["acceptance_criteria"] if "args" in ac]
    if declared and len(declared) != len(ac_ids):
        errors.append("acceptance_criteria: literal args must be declared for every criterion or for none")
    planned = {c["acceptance_criterion"] for c in spec["test_plan"]["cases"]}
    for c in planned - set(ac_ids):
        errors.append(f"test_plan: unknown acceptance criterion {c}")
    for ac in ac_ids:
        if ac not in planned:
            errors.append(f"test_plan: {ac} has no planned test")
    for p in spec["scope"]["write"] + spec["scope"]["read"]:
        if not path_is_safe(p):
            errors.append(f"scope: unsafe path {p!r}")
    for p in spec["scope"]["write"]:
        hit = scope_conflicts(p, project["protected_paths"])
        if hit:
            errors.append(f"scope.write: {p!r} overlaps protected {hit}")
    rb = spec["rollback"]
    if spec["profile"] == "critical" and not rb["required"]:
        errors.append("rollback.required: mandatory for critical profile")
    if rb["required"] and not rb["plan"]:
        errors.append("rollback.plan: required when rollback.required")
    identities = {a["role"]: a["identity"] for a in project["agents"]}
    for role, ident in spec["agents"].items():
        if identities.get(role) != ident:
            errors.append(f"agents.{role}: not the project's authorized {role}")
    return errors + _ambiguity_errors(spec)


def validate_spec(spec: Any, project: dict[str, Any]) -> str:
    """Validate a spec against an already validated project. Returns its digest."""
    errors = validate(SPEC_SCHEMA, spec)
    if errors:
        raise GovernanceError("invalid spec", errors)
    if len(canonical_bytes(spec)) > MAX_CANONICAL_BYTES:
        raise GovernanceError("spec too large", [f"> {MAX_CANONICAL_BYTES} canonical bytes"])
    errors = _semantic_errors(spec, project)
    if errors:
        raise GovernanceError("spec not ready", errors)
    return spec_digest(spec)
