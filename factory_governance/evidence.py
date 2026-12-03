"""Evidence Contract (factory.evidence/v1).

Evidence is data about a validation. Its own fields are claims. Governance
accepts an evidence record only when an independent ProvenanceVerifier attests
its provenance class (e.g. "captured by a trusted executor job in run X").
A digest or hash chain proves integrity of the record, not that a test ran.

Classes:
- execution          deterministic tool run by the executor (exit code required)
- agent_verdict      model output captured by the pipeline (never an objective control)
- human_observation  observed human action, e.g. a verified human merge
- fixture            test data; never satisfies any gate
"""

from dataclasses import dataclass
from typing import Any, Protocol

from factory_governance import GovernanceError
from factory_governance.canonical import digest
from factory_governance.policy import VALIDATION_KINDS
from factory_governance.schema import (
    DIGEST, IDENT, LOGIN, SHA40, SHA256_HEX, TIMESTAMP, Bool, Const, Int, List, Nullable, Obj, Str, validate,
)

SCHEMA_VERSION = "factory.evidence/v1"
EVIDENCE_KINDS = VALIDATION_KINDS + ("tests_generated", "implementation", "merge_observation")
CLASSES = ("execution", "agent_verdict", "human_observation", "fixture")
RESULTS = ("PASS", "FAIL", "ERROR", "SKIPPED", "BLOCK")

EXECUTION_KINDS = ("red_tests", "green_tests", "regression", "lint", "typecheck", "coverage",
                   "gitleaks", "semgrep", "osv_scanner", "zizmor")

# kind -> (required class, allowed producing roles)
KIND_RULES: dict[str, tuple[str, tuple[str, ...]]] = {
    **{k: ("execution", ("executor",)) for k in EXECUTION_KINDS},
    "threat_model": ("agent_verdict", ("architect", "auditor")),
    "tests_generated": ("agent_verdict", ("tester",)),
    "implementation": ("agent_verdict", ("developer",)),
    "review": ("agent_verdict", ("reviewer",)),
    "audit": ("agent_verdict", ("auditor",)),
    "merge_observation": ("human_observation", ("human_approver",)),
}

EVIDENCE_SCHEMA = Obj({
    "schema_version": (Const(SCHEMA_VERSION), True),
    "kind": (Str(enum=EVIDENCE_KINDS), True),
    "spec_id": (Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$"), True),
    "spec_digest": (Str(pattern=DIGEST), True),
    "base_sha": (Str(pattern=SHA40), True),
    "candidate_sha": (Str(pattern=SHA40), True),
    "content_digest": (Str(pattern=DIGEST), True),
    "criteria": (List(Str(pattern=r"^(AC|REQ|NFR|SEC)-[1-9][0-9]{0,3}$")), True),
    "executor": (Obj({
        "identity": (Str(pattern=r"^[A-Za-z0-9][A-Za-z0-9-]{0,62}$"), True),
        "role": (Str(enum=("architect", "tester", "developer", "reviewer", "auditor",
                           "executor", "human_approver")), True),
        "class": (Str(enum=CLASSES), True),
    }), True),
    "result": (Str(enum=RESULTS), True),
    "exit_code": (Nullable(Int(0, 255)), True),
    "run": (Obj({
        "id": (Str(pattern=r"^[0-9]{1,20}$"), True),
        "attempt": (Int(1, 100), True),
        "job": (Str(pattern=IDENT), True),
    }), True),
    "artifacts": (List(Obj({
        "name": (Str(max_len=200), True),
        "sha256": (Str(pattern=SHA256_HEX), True),
    }), unique_key="name"), True),
    "produced_at": (Str(pattern=TIMESTAMP), True),
    "changed_paths": (List(Str(max_len=300), max_items=2000), False),
    "approvals": (List(Obj({
        "login": (Str(pattern=LOGIN), True),
        "codeowner": (Bool(), True),
    }), min_items=1, unique_key="login"), False),
})


class ProvenanceVerifier(Protocol):
    def attest(self, evidence: dict[str, Any]) -> str | None:
        """Return the provenance class proven for this record, or None."""


class NoTrustedProvenance:
    """Default: no trusted evidence channel is integrated yet (BLOCKED)."""

    def attest(self, evidence: dict[str, Any]) -> str | None:
        return None


@dataclass(frozen=True)
class AcceptedEvidence:
    digest: str
    record: dict[str, Any]


def check_evidence(ev: Any, *, project: dict[str, Any], spec: dict[str, Any], spec_digest: str,
                   candidate_sha: str, provenance: ProvenanceVerifier) -> AcceptedEvidence:
    errors = validate(EVIDENCE_SCHEMA, ev)
    if errors:
        raise GovernanceError("invalid evidence", errors)
    kind, ex = ev["kind"], ev["executor"]
    required_class, roles = KIND_RULES[kind]
    if ex["class"] == "fixture":
        raise GovernanceError("fixture evidence never satisfies a gate", [kind])
    if ex["class"] != required_class:
        raise GovernanceError("wrong evidence class", [f"{kind} requires {required_class}"])
    if ex["role"] not in roles:
        raise GovernanceError("role not allowed to produce this evidence", [f"{ex['role']} -> {kind}"])
    errors = []
    for key, want in (("spec_id", spec["spec_id"]), ("spec_digest", spec_digest),
                      ("base_sha", spec["base_sha"]), ("candidate_sha", candidate_sha)):
        if ev[key] != want:
            errors.append(f"{key}: stale or foreign evidence")
    agents = {a["identity"]: a["role"] for a in project["agents"]}
    if ex["role"] == "human_approver":
        if ex["identity"] in agents:
            errors.append("executor: a model or tool cannot act as human approver")
    elif agents.get(ex["identity"]) != ex["role"]:
        errors.append("executor: identity is not the project's agent for this role")
    if required_class == "execution":
        if ev["exit_code"] is None:
            errors.append("exit_code: required for execution evidence")
        elif ev["result"] == "PASS" and ev["exit_code"] != 0:
            errors.append("exit_code: PASS with non-zero exit code")
        elif ev["result"] == "FAIL" and ev["exit_code"] == 0:
            errors.append("exit_code: FAIL with zero exit code")
    elif ev["exit_code"] is not None:
        errors.append("exit_code: only execution evidence carries an exit code")
    if ev["result"] == "BLOCK" and kind != "audit":
        errors.append("result: only the auditor can BLOCK")
    if kind == "implementation" and "changed_paths" not in ev:
        errors.append("changed_paths: required for implementation evidence")
    if kind == "merge_observation" and "approvals" not in ev:
        errors.append("approvals: required for merge observation")
    if errors:
        raise GovernanceError("evidence rejected", errors)
    attested = provenance.attest(ev)
    if attested != required_class:
        raise GovernanceError("evidence provenance not attested by a trusted mechanism",
                              [f"{kind}: attested={attested!r}"])
    return AcceptedEvidence(digest(ev), ev)


def contradictions(records: list[dict[str, Any]]) -> list[str]:
    """Same kind, candidate and criteria with different results."""
    seen: dict[tuple, str] = {}
    out = []
    for r in records:
        key = (r["kind"], r["candidate_sha"], tuple(sorted(r["criteria"])))
        if key in seen and seen[key] != r["result"]:
            out.append(f"{r['kind']}: contradictory results {seen[key]} vs {r['result']}")
        seen.setdefault(key, r["result"])
    return out
