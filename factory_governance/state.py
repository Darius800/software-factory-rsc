"""Deterministic task state machine.

Pure functions over an immutable Task. No clock reads (``now`` is passed in),
no I/O, no agent dispatch, no merge. MERGED records a verified observation of
a human merge; this component never performs one.
"""

from dataclasses import dataclass, field, replace
from datetime import datetime
from typing import Any

from factory_governance import GovernanceError
from factory_governance.authorization import (
    AuthorityVerifier, AuthorizationDecision, NonceLedger, check_authorization,
)
from factory_governance.canonical import digest
from factory_governance.evidence import ProvenanceVerifier, check_evidence, contradictions
from factory_governance.policy import STAGE_OF_KIND, check_changed_paths
from factory_governance.project import validate_project
from factory_governance.spec import scope_fingerprint, validate_spec

STATES = (
    "DRAFT", "SPEC_VALIDATED", "AUTHORIZED", "TESTS_GENERATED", "RED_VERIFIED",
    "IMPLEMENTED", "GREEN_VERIFIED", "SECURITY_VERIFIED", "REVIEWED", "AUDITED",
    "GO", "MERGED", "REWORK_REQUIRED", "BLOCKED", "CANCELLED", "READY_FOR_MERGE",
)
TERMINAL = ("MERGED",)
REAUTHORIZABLE = ("CANCELLED", "BLOCKED")

# Every legal edge. Anything else is refused.
TRANSITIONS: dict[str, tuple[str, ...]] = {
    "DRAFT": ("SPEC_VALIDATED",),
    "SPEC_VALIDATED": ("AUTHORIZED",),
    "AUTHORIZED": ("TESTS_GENERATED",),
    "TESTS_GENERATED": ("RED_VERIFIED", "BLOCKED"),
    "RED_VERIFIED": ("IMPLEMENTED",),
    "IMPLEMENTED": ("GREEN_VERIFIED", "REWORK_REQUIRED", "BLOCKED"),
    # GREEN_VERIFIED -> REVIEWED and the READY_FOR_MERGE edges exist only for the
    # FAST and STANDARD execution profiles; the engine methods select the edge
    # by profile, so a STRICT engine can never take them.
    "GREEN_VERIFIED": ("SECURITY_VERIFIED", "REVIEWED", "REWORK_REQUIRED", "BLOCKED"),
    "SECURITY_VERIFIED": ("REVIEWED", "REWORK_REQUIRED", "BLOCKED"),
    "REVIEWED": ("AUDITED", "READY_FOR_MERGE", "REWORK_REQUIRED", "BLOCKED"),
    "AUDITED": ("GO", "READY_FOR_MERGE"),
    "GO": ("MERGED",),
    "READY_FOR_MERGE": ("MERGED",),
    "REWORK_REQUIRED": ("IMPLEMENTED", "BLOCKED"),
    "BLOCKED": ("AUTHORIZED",),
    "CANCELLED": ("AUTHORIZED",),
    "MERGED": (),
}
for _s in STATES:
    if _s not in TERMINAL + ("CANCELLED",):
        TRANSITIONS[_s] = TRANSITIONS[_s] + ("CANCELLED",)

_GATED = ("GREEN_VERIFIED", "SECURITY_VERIFIED", "REVIEWED", "AUDITED")
EXECUTION_PROFILES = ("fast", "standard", "strict")
# Evidence a FAST or STANDARD candidate needs before READY_FOR_MERGE (gated stages).
PROFILE_VALIDATIONS = {
    "fast": ("green_tests", "regression", "review"),
    "standard": ("green_tests", "regression", "gitleaks", "semgrep", "osv_scanner", "review"),
}


# Kinds produced by mandatory security scanners but gated at another stage (see _stage).
SECURITY_FAIL_ONLY_KINDS = frozenset({"lint"})


@dataclass(frozen=True)
class Task:
    spec_id: str
    spec_digest: str
    scope_fingerprint: str
    state: str = "DRAFT"
    rework_count: int = 0
    authorization: AuthorizationDecision | None = None
    tests_sha: str | None = None
    candidate_sha: str | None = None
    accepted: tuple[tuple[str, str, str, str], ...] = ()   # (stage, kind, candidate, digest)
    consumed: frozenset[str] = frozenset()
    history: tuple[tuple[str, str, str], ...] = ()          # (from, to, reason)

    @property
    def agent_dispatch_allowed(self) -> bool:
        """True only for live, authenticated, replay-protected, non-fixture authority."""
        return (self.authorization is not None and self.authorization.executable
                and self.state not in TERMINAL + REAUTHORIZABLE)


@dataclass
class GovernanceEngine:
    project: dict[str, Any]
    spec: dict[str, Any]
    authority: AuthorityVerifier
    provenance: ProvenanceVerifier
    ledger: NonceLedger
    execution_profile: str = "strict"
    audit_enabled: bool = True
    project_digest: str = field(init=False)
    spec_digest: str = field(init=False)

    def __post_init__(self) -> None:
        if (self.execution_profile not in EXECUTION_PROFILES or type(self.audit_enabled) is not bool
                or (self.execution_profile == "strict" and not self.audit_enabled)
                or (self.execution_profile == "fast" and self.audit_enabled)):
            raise GovernanceError("invalid execution profile", [str(self.execution_profile)])
        validate_project(self.project)
        self.project_digest = digest(self.project)
        self.spec_digest = validate_spec(self.spec, self.project)

    # ---- helpers -------------------------------------------------------

    def _move(self, task: Task, to: str, reason: str, **changes: Any) -> Task:
        if to not in TRANSITIONS[task.state]:
            raise GovernanceError("illegal transition", [f"{task.state} -> {to}"])
        return replace(task, state=to, history=task.history + ((task.state, to, reason),), **changes)

    def _require(self, task: Task, *states: str) -> None:
        if task.state not in states:
            raise GovernanceError("illegal transition", [f"{task.state} does not allow this event"])

    def _require_operation(self, task: Task, op: str) -> None:
        if task.authorization is None or op not in task.authorization.operations:
            raise GovernanceError("operation not authorized", [op])

    def _accept(self, task: Task, records: list[Any], candidate: str) -> list[tuple[str, dict]]:
        out = []
        for ev in records:
            acc = check_evidence(ev, project=self.project, spec=self.spec, spec_digest=self.spec_digest,
                                 candidate_sha=candidate, provenance=self.provenance)
            if acc.digest in task.consumed or acc.digest in [d for d, _ in out]:
                raise GovernanceError("evidence reuse", [acc.digest])
            out.append((acc.digest, acc.record))
        bad = contradictions([r for _, r in out])
        if bad:
            raise GovernanceError("contradictory evidence", bad)
        return out

    def _rework(self, task: Task, reason: str, accepted: list[tuple[str, dict]]) -> Task:
        count = task.rework_count + 1
        consumed = task.consumed | {d for d, _ in accepted}
        if count > self.project["max_rework"]:
            return self._move(task, "BLOCKED", f"rework limit exceeded: {reason}",
                              rework_count=count, consumed=consumed)
        return self._move(task, "REWORK_REQUIRED", reason, rework_count=count, consumed=consumed)

    def _ac_ids(self) -> set[str]:
        return {ac["id"] for ac in self.spec["acceptance_criteria"]}

    # ---- events --------------------------------------------------------

    def new_task(self) -> Task:
        return Task(self.spec["spec_id"], self.spec_digest, scope_fingerprint(self.spec))

    def mark_spec_validated(self, task: Task) -> Task:
        self._require(task, "DRAFT")
        return self._move(task, "SPEC_VALIDATED", "spec meets definition of ready")

    def authorize(self, task: Task, auth: Any, now: datetime) -> Task:
        self._require(task, "SPEC_VALIDATED", *REAUTHORIZABLE)
        if task.spec_digest != self.spec_digest:
            raise GovernanceError("spec changed since validation", [])
        if self.project["adapter"] == "none":
            raise GovernanceError("project has no adapter; tests cannot be executed", [])
        decision = check_authorization(
            auth, project=self.project, project_digest=self.project_digest, spec=self.spec,
            spec_digest=self.spec_digest, now=now, verifier=self.authority, ledger=self.ledger)
        reset = task.state in REAUTHORIZABLE
        return self._move(task, "AUTHORIZED", "human authorization verified", authorization=decision,
                          rework_count=0 if reset else task.rework_count,
                          tests_sha=None if reset else task.tests_sha,
                          candidate_sha=None if reset else task.candidate_sha,
                          accepted=() if reset else task.accepted)

    def record_tests(self, task: Task, ev: dict[str, Any]) -> Task:
        self._require(task, "AUTHORIZED")
        self._require_operation(task, "generate_tests")
        if ev.get("kind") != "tests_generated":
            raise GovernanceError("expected tests_generated evidence", [])
        [(d, r)] = self._accept(task, [ev], ev.get("candidate_sha", ""))
        if r["result"] != "PASS" or r["candidate_sha"] == self.spec["base_sha"]:
            raise GovernanceError("tests not generated", [])
        missing = self._ac_ids() - set(r["criteria"])
        if missing:
            raise GovernanceError("generated tests do not cover all acceptance criteria", sorted(missing))
        return self._move(task, "TESTS_GENERATED", "tester output captured", tests_sha=r["candidate_sha"],
                          consumed=task.consumed | {d},
                          accepted=task.accepted + (("TESTS_GENERATED", r["kind"], r["candidate_sha"], d),))

    def verify_red(self, task: Task, records: list[dict[str, Any]]) -> Task:
        self._require(task, "TESTS_GENERATED")
        self._require_operation(task, "verify")
        accepted = self._accept(task, records, task.tests_sha or "")
        red = [r for _, r in accepted if r["kind"] == "red_tests"]
        if len(red) != len(accepted) or not red:
            raise GovernanceError("red stage takes only red_tests evidence", [])
        if any(r["result"] in ("ERROR", "SKIPPED") for r in red):
            raise GovernanceError("red verification inconclusive", [])
        failed = set().union(*[set(r["criteria"]) for r in red if r["result"] == "FAIL"])
        passed_early = set().union(*[set(r["criteria"]) for r in red if r["result"] == "PASS"])
        if passed_early or self._ac_ids() - failed:
            bad = sorted(passed_early | (self._ac_ids() - failed))
            return self._move(task, "BLOCKED", f"tests did not fail on base for {bad}; human review needed",
                              consumed=task.consumed | {d for d, _ in accepted})
        return self._move(task, "RED_VERIFIED", "new tests fail on base", consumed=task.consumed | {d for d, _ in accepted},
                          accepted=task.accepted + tuple(("RED_VERIFIED", r["kind"], r["candidate_sha"], d) for d, r in accepted))

    def record_implementation(self, task: Task, ev: dict[str, Any]) -> Task:
        self._require(task, "RED_VERIFIED", "REWORK_REQUIRED")
        self._require_operation(task, "implement")
        if task.state == "REWORK_REQUIRED" and task.tests_sha is None:
            raise GovernanceError("rework without verified tests", [])
        if scope_fingerprint(self.spec) != task.scope_fingerprint or self.spec_digest != task.spec_digest:
            raise GovernanceError("scope or criteria changed during rework", [])
        if ev.get("kind") != "implementation":
            raise GovernanceError("expected implementation evidence", [])
        cand = ev.get("candidate_sha", "")
        if cand in (self.spec["base_sha"], task.tests_sha, task.candidate_sha):
            raise GovernanceError("implementation must produce a new candidate SHA", [])
        [(d, r)] = self._accept(task, [ev], cand)
        if r["result"] != "PASS":
            raise GovernanceError("developer reported no implementation", [])
        errors = check_changed_paths(r["changed_paths"], self.spec["scope"]["write"],
                                     self.project["protected_paths"])
        if errors:
            raise GovernanceError("implementation outside authorized scope", errors)
        return self._move(task, "IMPLEMENTED", "developer output captured", candidate_sha=cand,
                          consumed=task.consumed | {d},
                          accepted=task.accepted + (("IMPLEMENTED", r["kind"], cand, d),))

    def _stage(self, task: Task, records: list[dict[str, Any]], stage: str, prev: str) -> Task:
        self._require(task, prev)
        self._require_operation(task, {"GREEN_VERIFIED": "verify", "SECURITY_VERIFIED": "verify",
                                       "REVIEWED": "review", "AUDITED": "audit"}[stage])
        accepted = self._accept(task, records, task.candidate_sha or "")
        required = {k for k in self.project["required_validations"] if STAGE_OF_KIND[k] == stage}
        kinds = {r["kind"] for _, r in accepted}
        # A security scanner that feeds a kind of another stage (actionlint/shellcheck -> lint) may only
        # contribute a conclusive FAIL here: it routes to bounded rework and can never satisfy this stage.
        foreign = sorted({r["kind"] for _, r in accepted if STAGE_OF_KIND.get(r["kind"]) != stage
                          and not (stage == "SECURITY_VERIFIED" and r["kind"] in SECURITY_FAIL_ONLY_KINDS
                                   and r["result"] == "FAIL")})
        if foreign:
            raise GovernanceError("evidence for another stage", foreign)
        results = [r["result"] for _, r in accepted]
        if "BLOCK" in results:
            return self._move(task, "BLOCKED", "auditor blocked the task",
                              consumed=task.consumed | {d for d, _ in accepted})
        if "FAIL" in results:
            failed = sorted({r["kind"] for _, r in accepted if r["result"] == "FAIL"})
            return self._rework(task, f"{stage} failed: {failed}", accepted)
        if any(x in ("ERROR", "SKIPPED") for x in results):
            raise GovernanceError("pending or inconclusive checks", sorted(
                {r["kind"] for _, r in accepted if r["result"] in ("ERROR", "SKIPPED")}))
        missing = sorted(required - kinds)
        if missing:
            raise GovernanceError("missing required evidence", missing)
        if stage == "GREEN_VERIFIED":
            green = set().union(*[set(r["criteria"]) for _, r in accepted if r["kind"] == "green_tests"])
            if self._ac_ids() - green:
                raise GovernanceError("acceptance criteria without green evidence",
                                      sorted(self._ac_ids() - green))
        return self._move(task, stage, f"{stage} evidence accepted",
                          consumed=task.consumed | {d for d, _ in accepted},
                          accepted=task.accepted + tuple((stage, r["kind"], r["candidate_sha"], d)
                                                         for d, r in accepted))

    def verify_green(self, task: Task, records: list[dict[str, Any]]) -> Task:
        return self._stage(task, records, "GREEN_VERIFIED", "IMPLEMENTED")

    def verify_security(self, task: Task, records: list[dict[str, Any]]) -> Task:
        if self.execution_profile == "fast":
            raise GovernanceError("FAST profile has no security stage", [])
        return self._stage(task, records, "SECURITY_VERIFIED", "GREEN_VERIFIED")

    def review(self, task: Task, records: list[dict[str, Any]]) -> Task:
        prev = "GREEN_VERIFIED" if self.execution_profile == "fast" else "SECURITY_VERIFIED"
        return self._stage(task, records, "REVIEWED", prev)

    def audit(self, task: Task, records: list[dict[str, Any]]) -> Task:
        if not self.audit_enabled:
            raise GovernanceError("audit disabled for this execution profile", [])
        return self._stage(task, records, "AUDITED", "REVIEWED")

    def verdict(self, task: Task) -> Task:
        return self.go(task) if self.execution_profile == "strict" else self.ready_for_merge(task)

    def ready_for_merge(self, task: Task) -> Task:
        """FAST/STANDARD verdict: profile gates passed; never equivalent to a STRICT GO."""
        if self.execution_profile == "strict":
            raise GovernanceError("STRICT tasks end in GO", [])
        self._require(task, "AUDITED" if self.audit_enabled else "REVIEWED")
        have = {(kind, cand) for stage, kind, cand, _ in task.accepted if stage in _GATED}
        kinds = PROFILE_VALIDATIONS[self.execution_profile] + (("audit",) if self.audit_enabled else ())
        missing = sorted(k for k in kinds if (k, task.candidate_sha) not in have)
        if missing:
            raise GovernanceError("profile validations missing for current candidate", missing)
        return self._move(task, "READY_FOR_MERGE",
                          f"{self.execution_profile} profile gates passed; awaiting human merge")

    def go(self, task: Task) -> Task:
        """Factory verdict. Re-checks that every required validation passed for the current candidate."""
        if self.execution_profile != "strict":
            raise GovernanceError("only STRICT tasks reach GO", [])
        self._require(task, "AUDITED")
        have = {(kind, cand) for stage, kind, cand, _ in task.accepted if stage in _GATED}
        missing = sorted(k for k in self.project["required_validations"]
                         if STAGE_OF_KIND[k] in _GATED and (k, task.candidate_sha) not in have)
        if missing:
            raise GovernanceError("required validations missing for current candidate", missing)
        return self._move(task, "GO", "all gates passed for candidate; awaiting human merge")

    def observe_merge(self, task: Task, ev: dict[str, Any]) -> Task:
        """Record a verified human merge. This component never merges."""
        self._require(task, "GO", "READY_FOR_MERGE")
        if ev.get("kind") != "merge_observation":
            raise GovernanceError("expected merge_observation evidence", [])
        [(d, r)] = self._accept(task, [ev], task.candidate_sha or "")
        if r["result"] != "PASS":
            raise GovernanceError("merge not observed", [])
        ha = self.project["human_approval"]
        agent_ids = {a["identity"] for a in self.project["agents"]}
        approvals = [a for a in r["approvals"]
                     if a["login"] in ha["approvers"] and a["login"] not in agent_ids]
        errors = []
        if r["executor"]["identity"] not in ha["approvers"]:
            errors.append("merge performed by a non-approver")
        if len(approvals) < ha["min_approvals"]:
            errors.append("insufficient human approvals")
        if ha["require_codeowner"] and not any(a["codeowner"] for a in approvals):
            errors.append("codeowner approval required")
        if errors:
            raise GovernanceError("unauthorized merge", errors)
        return self._move(task, "MERGED", "verified human merge observed", consumed=task.consumed | {d})

    def cancel(self, task: Task, reason: str) -> Task:
        if task.state in TERMINAL + ("CANCELLED",):
            raise GovernanceError("illegal transition", [f"{task.state} -> CANCELLED"])
        return self._move(task, "CANCELLED", reason)
