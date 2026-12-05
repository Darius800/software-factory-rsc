"""Bounded delegation contract. Validation only; not an executable authority.

A trusted issuer must separately authenticate the owner grant, reserve its quota
and derived authorization atomically, and enforce revocation at every stage.
This module deliberately cannot authorize inference or merges.
"""

from datetime import timedelta
from typing import Any

from factory_governance import GovernanceError
from factory_governance.authorization import OPERATIONS, parse_time
from factory_governance.canonical import digest
from factory_governance.policy import policy_digest, path_is_safe, scope_conflicts
from factory_governance.schema import DIGEST, LOGIN, REPO, TIMESTAMP, Const, Int, List, Obj, Str, validate
from factory_governance.spec import validate_spec

SCHEMA = Obj({
    "schema_version": (Const("factory.delegation/v1"), True),
    "owner": (Str(pattern=LOGIN), True),
    "repository": (Str(pattern=REPO), True),
    "branch": (Str(max_len=100), True),
    "project_digest": (Str(pattern=DIGEST), True),
    "policy_digest": (Str(pattern=DIGEST), True),
    "nonce": (Str(pattern=r"^[A-Za-z0-9_-]{22,128}$"), True),
    "issued_at": (Str(pattern=TIMESTAMP), True),
    "expires_at": (Str(pattern=TIMESTAMP), True),
    "operations": (List(Str(enum=OPERATIONS), min_items=1), True),
    "write_scope": (List(Str(max_len=200), min_items=1), True),
    "budget": (Obj({
        "max_tasks": (Int(1, 100), True),
        "max_agent_invocations_per_task": (Int(1, 12), True),
        "max_minutes_per_run": (Int(1, 120), True),
        "max_runs_per_day": (Int(1, 20), True),
    }), True),
    # v1.1.0 batch authorization: an optional closed set of tasks, each bound to
    # its specification content without base_sha (spec_content_digest), so that
    # a base change is revalidated rather than a scope change, and the issue
    # that hosts the grant comment (a queue issue) when it is not each task's own.
    "specs": (List(Obj({
        "spec_id": (Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$"), True),
        "content_digest": (Str(pattern=DIGEST), True),
    }), min_items=1, max_items=100), False),
    "issue": (Int(1), False),
})


def spec_content_digest(spec: dict) -> str:
    """Digest of a specification without its base commit."""
    return digest({key: value for key, value in spec.items() if key != "base_sha"})


def validate_delegation(grant: Any, project: dict, *, now) -> str:
    errors = validate(SCHEMA, grant)
    if errors:
        raise GovernanceError("invalid delegation", errors)
    expected = {"repository": project["repository"],
                "branch": project["authorized_branch"],
                "project_digest": digest(project), "policy_digest": policy_digest()}
    errors = [f"{k}: does not match" for k, v in expected.items() if grant[k] != v]
    if grant["owner"] not in project["human_approval"]["approvers"]:
        errors.append("owner: not a declared approver")
    try:
        issued, expires = parse_time(grant["issued_at"]), parse_time(grant["expires_at"])
        if not issued <= now < expires or expires - issued > timedelta(days=30):
            errors.append("invalid delegation validity window")
    except ValueError:
        errors.append("invalid delegation timestamps")
    for field in ("operations", "write_scope"):
        if len(set(grant[field])) != len(grant[field]):
            errors.append(f"{field}: duplicate entries")
    if "specs" in grant:
        ids = [row["spec_id"] for row in grant["specs"]]
        if len(set(ids)) != len(ids):
            errors.append("specs: duplicate entries")
        if len(ids) > grant["budget"]["max_tasks"]:
            errors.append("specs: more tasks than the batch budget")
    for scope in grant["write_scope"]:
        if not path_is_safe(scope) or scope_conflicts(scope, project["protected_paths"]):
            errors.append(f"unsafe or protected scope: {scope}")
    for key, limit in grant["budget"].items():
        project_limit = project["budget"].get(key)
        if project_limit is not None and limit > project_limit:
            errors.append(f"budget: exceeds project cap {key}")
    if errors:
        raise GovernanceError("delegation not bound to project", errors)
    return digest(grant)


def check_delegated_spec(grant: dict, project: dict, spec: dict, *, now,
                         operations: tuple[str, ...]) -> str:
    """Conservative scope containment: identical approved patterns or literals.

    Do not infer glob subset relationships. The ordinary changed-path checks
    remain mandatory even for identical approved patterns.
    """
    from factory_governance.policy import path_matches
    validate_delegation(grant, project, now=now)
    spec_hash = validate_spec(spec, project)
    if "specs" in grant and {"spec_id": spec["spec_id"], "content_digest": spec_content_digest(spec)}             not in grant["specs"]:
        raise GovernanceError("task outside the authorized batch", [spec["spec_id"]])
    if not operations or len(set(operations)) != len(operations) or not set(operations) <= set(grant["operations"]):
        raise GovernanceError("operations outside delegation")
    for scope in spec["scope"]["write"]:
        if scope in grant["write_scope"]:
            continue
        if any(c in scope for c in "*?") or not any(path_matches(p, scope) for p in grant["write_scope"]):
            raise GovernanceError("task scope outside delegation", [scope])
    return spec_hash
