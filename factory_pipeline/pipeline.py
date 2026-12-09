"""Stage functions of the Factory pipeline.

Each stage: load the task from durable state, act, produce evidence, store
the evidence (write-once), drive the governance engine and save the new task
state with compare-and-swap. Stages run in separate jobs; nothing is kept in
memory between them. Providers, executors and the publisher are injected so
the same code runs in GitHub Actions and in the offline end-to-end test.

Verdicts: GO (human merge allowed), REWORK_REQUIRED (max two reworks),
BLOCKED (human decision needed), NOT_READY (inconclusive; nothing advanced).
"""

import hashlib
import json
from dataclasses import asdict, dataclass, field, replace
from datetime import datetime, timezone
from typing import Any, Callable, Protocol

from factory_governance import GovernanceError
from factory_governance.authorization import AuthorizationDecision, parse_time
from factory_governance.canonical import canonical_bytes, digest, load_strict
from factory_governance.state import GovernanceEngine, Task
from factory_exec.oracle import classify, validate_tests
from factory_exec import ExecError
from factory_exec.line_coverage import validate_report
from factory_exec.tamper import candidate_findings
from factory_pipeline import PipelineError, StageFailure
from factory_pipeline import changeset as cs
from factory_pipeline.validation_contract import (validate_capabilities, validate_target, verify_target,
                                                  classify_missing, oracle_input_errors, validate_coverage_scope)
from factory_state.authority import GitHubCommentAuthority  # noqa: F401  (re-exported for callers)
from factory_state.ledger import DurableNonceLedger, StateBook

EXECUTOR_JOBS = {"execution": ("red", "green", "security"), "agent_verdict": ("tests", "implement", "review", "audit")}


# ---- task (de)serialization ----------------------------------------------------------

def task_to_json(task: Task) -> dict:
    d = asdict(task)
    d["accepted"] = [list(a) for a in task.accepted]
    d["consumed"] = sorted(task.consumed)
    d["history"] = [list(h) for h in task.history]
    if d.get("authorization"):
        d["authorization"]["operations"] = list(task.authorization.operations)
    return d


def task_from_json(d: dict) -> Task:
    auth = d.get("authorization")
    return Task(spec_id=d["spec_id"], spec_digest=d["spec_digest"], scope_fingerprint=d["scope_fingerprint"],
                state=d["state"], rework_count=d["rework_count"],
                authorization=AuthorizationDecision(**{**auth, "operations": tuple(auth["operations"])}) if auth else None,
                tests_sha=d["tests_sha"], candidate_sha=d["candidate_sha"],
                accepted=tuple(tuple(a) for a in d["accepted"]), consumed=frozenset(d["consumed"]),
                history=tuple(tuple(h) for h in d["history"]))


class StoreProvenance:
    """Offline provenance: evidence counts only if a trusted stage stored it under the expected job.
    In GitHub Actions, factory_state.authority.GitHubRunProvenance adds the run checks."""

    def __init__(self, book: StateBook, task_id: str):
        self.book, self.task_id = book, task_id

    def attest(self, ev: dict) -> str | None:
        stored = self.book.evidence(self.task_id).get(digest(ev)[7:])
        if stored is None or stored["record"] != ev:
            return None
        cls = ev["executor"]["class"]
        return cls if ev["run"]["job"] in EXECUTOR_JOBS.get(cls, ()) and stored["producer"]["job"] == ev["run"]["job"] \
            else None


class Executor(Protocol):
    def acceptance(self, tree: dict[str, bytes], tests: dict, phase: str) -> list: ...
    def regression(self, tree: dict[str, bytes]) -> dict: ...
    def coverage(self, source: bytes, oracle: dict, contract: dict, path: str) -> dict: ...


@dataclass
class Context:
    project: dict
    spec: dict
    book: StateBook
    task_id: str
    base_tree: dict[str, bytes]
    run: dict
    authority: Any
    provenance: Any = None
    clock: Callable[[], str] = lambda: datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    log: list = field(default_factory=list)
    core_sha: str | None = None
    runner: str | None = None
    check_budget: Callable[[], None] = lambda: None
    inference_limit: int | None = None
    call_key: str | None = None
    execution_profile: str = "strict"
    audit_enabled: bool = True

    def producer(self, job: str) -> dict:
        return {"run_id": self.run["id"], "job": job,
                **({"core_sha": self.core_sha, "runner": self.runner} if self.core_sha else {})}

    def engine(self, ledger=None) -> GovernanceEngine:
        return GovernanceEngine(self.project, self.spec, self.authority,
                                self.provenance or StoreProvenance(self.book, self.task_id), ledger,
                                self.execution_profile, self.audit_enabled)

    def agent(self, role: str) -> str:
        return next(a["identity"] for a in self.project["agents"] if a["role"] == role)


def _load(ctx: Context) -> Task:
    d = ctx.book.load_task(ctx.task_id)
    if d is None:
        raise PipelineError("task not found in durable state", [ctx.task_id])
    task = task_from_json(d)
    auth = _artifact(ctx, "authorization.json")
    if task.authorization is None or digest(auth) != task.authorization.authorization_digest:
        raise PipelineError("authorization artifact does not match the durable task")
    if task.spec_digest != digest(ctx.spec) or auth["project_digest"] != digest(ctx.project):
        raise PipelineError("specification or project contract changed; obtain new authorization")
    return task


def _save(ctx: Context, before: Task, after: Task) -> Task:
    ctx.book.save_task(ctx.task_id, task_to_json(after), before.state)
    if after.state in ("CANCELLED", "BLOCKED", "MERGED"):
        ctx.book.release(ctx.task_id, after.state)
    ctx.log.append((before.state, after.state))
    return after


def _artifact(ctx: Context, name: str) -> Any:
    raw = ctx.book.store.snapshot().files.get(f"tasks/{ctx.task_id}/artifacts/{name}")
    if raw is None:
        raise PipelineError("artifact missing from durable state", [name])
    return load_strict(raw)


def _put_artifact(ctx: Context, name: str, value: Any) -> None:
    path = f"tasks/{ctx.task_id}/artifacts/{name}"

    def build(files):
        if path in files:
            raise PipelineError("artifact already recorded (write-once)", [name])
        return {path: canonical_bytes(value) + b"\n"}
    ctx.book._update(build, f"factory: artifact {name} for {ctx.task_id}")


def _evidence(ctx: Context, *, kind: str, role: str, cls: str, candidate: str, result: str, criteria: list[str],
              payload: Any, job: str, exit_code: int | None = None, **extra) -> dict:
    ev = {"schema_version": "factory.evidence/v1", "kind": kind, "spec_id": ctx.spec["spec_id"],
          "spec_digest": digest(ctx.spec), "base_sha": ctx.spec["base_sha"], "candidate_sha": candidate,
          "content_digest": digest(payload), "criteria": sorted(criteria),
          "executor": {"identity": ctx.agent(role), "role": role, "class": cls}, "result": result,
          "exit_code": exit_code, "run": {**ctx.run, "job": job},
          "artifacts": [{"name": f"{kind}.json", "sha256": digest(payload)[7:]}], "produced_at": ctx.clock(), **extra}
    ctx.book.add_evidence(ctx.task_id, ev, ctx.producer(job))
    return ev


def _timestamp(ctx: Context, task: Task) -> int:
    auth = _artifact(ctx, "authorization.json")
    return int(parse_time(auth["issued_at"]).timestamp())


def _ac_ids(ctx: Context) -> list[str]:
    return sorted(ac["id"] for ac in ctx.spec["acceptance_criteria"])


def _acceptance(executor: Executor, tree: dict[str, bytes], oracle: dict, phase: str) -> list:
    results = executor.acceptance(tree, oracle, phase)
    if [(r.id, r.criterion) for r in results] != [(c["id"], c["criterion"]) for c in oracle["cases"]]:
        raise PipelineError("NOT_READY: executor results do not match the acceptance cases")
    if any(r.status not in {"pass", "fail", "missing", "error"} for r in results):
        raise PipelineError("NOT_READY: invalid acceptance result status")
    return results


# ---- stages ----------------------------------------------------------------------------------

def authorize(ctx: Context, auth: dict, now: datetime, *, ledger=None) -> Task:
    """Validate the human authorization and reserve nonce + repository lock before anything runs."""
    # Validate admission before reserving a nonce or creating a task.
    validate_capabilities(ctx.project, ctx.spec)
    validate_target(ctx.project, ctx.spec, ctx.base_tree)
    if "coverage_contract" in ctx.spec:
        validate_coverage_scope(ctx.project, ctx.spec, ctx.base_tree)
    engine = ctx.engine(ledger if ledger is not None else DurableNonceLedger(ctx.book, ctx.task_id, digest(auth)))
    task = engine.authorize(engine.mark_spec_validated(engine.new_task()), auth, now)   # reserves durably
    ctx.book.save_task(ctx.task_id, task_to_json(task), None)
    _put_artifact(ctx, "authorization.json", auth)
    return task


def validate_tester(ctx: Context, output: dict) -> None:
    oracle = output.get("oracle_tests")
    if validate_tests(oracle, languages=(ctx.project["language"],)):
        raise StageFailure("tester_oracle_schema", "invalid", "tester output refused: oracle schema")
    verify_target(ctx.spec, oracle)
    if {case["criterion"] for case in oracle["cases"]} != set(_ac_ids(ctx)):
        raise StageFailure("tester_coverage", "invalid", "Tester oracle tests must cover exactly the acceptance criteria")
    if oracle_input_errors(ctx.spec, oracle):
        raise StageFailure("tester_oracle_inputs", "invalid",
                           "Tester oracle inputs are missing or differ from the acceptance criteria")
    errors = cs.validate(output.get("changeset"), role="tester", base_sha=ctx.spec["base_sha"],
                         write_scope=ctx.spec["scope"]["write"], protected=ctx.project["protected_paths"])
    if errors:
        raise StageFailure("tester_changeset", "invalid", f"tester output refused: {errors[0]}")


def tests(ctx: Context, output: dict) -> Task:
    """Tester output: {"oracle_tests": factory.oracle-tests/v1, "changeset": tester changeset}."""
    before = _load(ctx)
    validate_tester(ctx, output)
    oracle, change = output["oracle_tests"], output["changeset"]
    covered = {case["criterion"] for case in oracle["cases"]}
    tree = cs.apply(ctx.base_tree, change)
    sha = cs.commit_sha(cs.tree_sha(tree), ctx.spec["base_sha"], f"test({ctx.spec['spec_id']}): independent tests",
                        _timestamp(ctx, before))
    _put_artifact(ctx, "oracle_tests.json", oracle)
    _put_artifact(ctx, "tests_changeset.json", change)
    ev = _evidence(ctx, kind="tests_generated", role="tester", cls="agent_verdict", candidate=sha, result="PASS",
                   criteria=sorted(covered), payload={"oracle": oracle, "changeset": change}, job="tests")
    return _save(ctx, before, ctx.engine().record_tests(before, ev))


def _bound_oracle(ctx: Context) -> dict:
    """The stored oracle, refused before execution when its inputs are not bound to the criteria.

    A RED verdict over unbound inputs proves nothing (a call without arguments fails on
    any base), and GREEN over them can never pass, so neither stage may run on it.
    """
    oracle = _artifact(ctx, "oracle_tests.json")
    errors = oracle_input_errors(ctx.spec, oracle)
    if errors:
        raise PipelineError("NOT_READY: oracle inputs are not bound to the acceptance criteria", errors[:20])
    return oracle


def red(ctx: Context, executor: Executor) -> Task:
    before = _load(ctx)
    oracle = _bound_oracle(ctx)
    tree = cs.apply(ctx.base_tree, _artifact(ctx, "tests_changeset.json"))
    results = _acceptance(executor, tree, oracle, "red")
    missing_is_red = classify_missing(ctx.project, ctx.spec, ctx.base_tree, tree, oracle, results)
    status, detail = classify(results, "red", missing_is_red=missing_is_red)
    payload = {"status": status, "detail": detail, "cases": [asdict(r) for r in results]}
    if status == "RED":
        ev = _evidence(ctx, kind="red_tests", role="executor", cls="execution", candidate=before.tests_sha,
                       result="FAIL", criteria=_ac_ids(ctx), payload=payload, job="red", exit_code=1)
    elif status == "INVALID_RED":
        passing = sorted({r.criterion for r in results if r.status == "pass"})
        ev = _evidence(ctx, kind="red_tests", role="executor", cls="execution", candidate=before.tests_sha,
                       result="PASS", criteria=passing, payload=payload, job="red", exit_code=0)
    else:
        _evidence(ctx, kind="red_tests", role="executor", cls="execution", candidate=before.tests_sha,
                  result="ERROR", criteria=_ac_ids(ctx), payload=payload, job="red", exit_code=1)
        raise PipelineError("NOT_READY: red verification inconclusive (infrastructure error)", [detail])
    return _save(ctx, before, ctx.engine().verify_red(before, [ev]))


def implement(ctx: Context, change: dict) -> Task:
    before = _load(ctx)
    tests_cs = _artifact(ctx, "tests_changeset.json")
    errors = cs.validate(change, role="developer", base_sha=ctx.spec["base_sha"],
                         write_scope=ctx.spec["scope"]["write"], protected=ctx.project["protected_paths"],
                         tester_paths=set(cs.changed_paths(tests_cs)))
    if errors:
        raise PipelineError("developer changeset refused", errors)
    tree = cs.apply(cs.apply(ctx.base_tree, tests_cs), change)
    # Rework attempts chain on the previous candidate so the published branch only fast-forwards.
    parent = before.candidate_sha if before.state == "REWORK_REQUIRED" and before.candidate_sha else before.tests_sha
    sha = cs.commit_sha(cs.tree_sha(tree), parent,
                        f"feat({ctx.spec['spec_id']}): {ctx.spec['title']} (attempt {before.rework_count + 1})",
                        _timestamp(ctx, before))
    _put_artifact(ctx, f"candidate_{sha}.json", {"parent": parent, "attempt": before.rework_count + 1,
                                                 "changeset": change})
    ev = _evidence(ctx, kind="implementation", role="developer", cls="agent_verdict", candidate=sha, result="PASS",
                   criteria=_ac_ids(ctx), payload=change, job="implement", changed_paths=cs.changed_paths(change))
    return _save(ctx, before, ctx.engine().record_implementation(before, ev))


def candidate_tree(ctx: Context, task: Task) -> dict[str, bytes]:
    tree = cs.apply(ctx.base_tree, _artifact(ctx, "tests_changeset.json"))
    return cs.apply(tree, _artifact(ctx, f"candidate_{task.candidate_sha}.json")["changeset"])


def _regression(executor, tree, changed_paths):
    """Run the regression with the Developer's changed paths when the executor can
    isolate candidate code from the verifier (T1); otherwise the plain regression."""
    import inspect
    if "candidate_paths" in inspect.signature(executor.regression).parameters:
        return executor.regression(tree, candidate_paths=list(changed_paths))
    return executor.regression(tree)


def green(ctx: Context, executor: Executor) -> Task:
    before = _load(ctx)
    validate_capabilities(ctx.project, ctx.spec)
    tree = candidate_tree(ctx, before)
    # T1: evaluators share their process with candidate code. Refuse, before
    # any execution, Developer changes that use evaluator-tampering primitives.
    change = _artifact(ctx, f"candidate_{before.candidate_sha}.json")["changeset"]
    tampering = candidate_findings(tree, cs.changed_paths(change))
    if tampering:
        raise PipelineError("NOT_READY: candidate uses evaluator-tampering primitives", tampering[:20])
    oracle = _bound_oracle(ctx)
    results = _acceptance(executor, tree, oracle, "green")
    status, detail = classify(results, "green", missing_is_red=False)
    reg = _regression(executor, tree, cs.changed_paths(change))
    payload = {"status": status, "detail": detail, "cases": [asdict(r) for r in results]}
    if status == "ERROR" or reg["status"] not in ("PASS", "FAIL"):
        raise PipelineError("NOT_READY: green or regression inconclusive", [detail, reg.get("reason", "")])
    evs = [
        _evidence(ctx, kind="green_tests", role="executor", cls="execution", candidate=before.candidate_sha,
                  result="PASS" if status == "PASS" else "FAIL", criteria=_ac_ids(ctx), payload=payload, job="green",
                  exit_code=0 if status == "PASS" else 1),
        _evidence(ctx, kind="regression", role="executor", cls="execution", candidate=before.candidate_sha,
                  result="PASS" if reg["status"] == "PASS" else "FAIL", criteria=[], payload=reg, job="green",
                  exit_code=0 if reg["status"] == "PASS" else 1),
    ]
    # Functional failure can route to bounded rework without executing coverage.
    # A successful GREEN path must carry the independently measured receipt.
    if "coverage" in ctx.project["required_validations"] and status == reg["status"] == "PASS":
        path = validate_coverage_scope(ctx.project, ctx.spec, ctx.base_tree, tree)
        contract = ctx.spec["coverage_contract"]
        try:
            report = executor.coverage(tree[path], oracle, contract, path)
            validate_report(report, tree[path], oracle, contract, path)
        except (ExecError, AttributeError) as exc:
            raise PipelineError("NOT_READY: coverage execution inconclusive") from exc
        receipt = {"candidate_sha": before.candidate_sha, "report": report}
        _put_artifact(ctx, f"coverage_{before.candidate_sha}.json", receipt)
        evs.append(_evidence(ctx, kind="coverage", role="executor", cls="execution",
                             candidate=before.candidate_sha, result=report["status"], criteria=[],
                             payload=receipt, job="green", exit_code=0 if report["status"] == "PASS" else 1))
    return _save(ctx, before, ctx.engine().verify_green(before, evs))


def security(ctx: Context, scanner: Callable[[dict[str, bytes], dict[str, bytes]], tuple[list, dict]]) -> Task:
    """scanner(base_tree, candidate_tree) -> (results, decision) using factory_security."""
    from factory_security.scan import evidence_records
    before = _load(ctx)
    results, decision = scanner(ctx.base_tree, candidate_tree(ctx, before))
    sctx = {"spec_id": ctx.spec["spec_id"], "spec_digest": digest(ctx.spec), "base_sha": ctx.spec["base_sha"],
            "candidate_sha": before.candidate_sha, "executor_identity": ctx.agent("executor"),
            "run": {**ctx.run, "job": "security"}, "produced_at": ctx.clock()}
    required = set(ctx.project["required_validations"])
    decision_status = decision["verdict"]
    incomplete = decision_status not in ("PASS", "FAIL")
    evs = []
    for rec in evidence_records(results, decision, sctx):
        # A conclusive FAIL from a mandatory scanner is kept even when its kind is not profile-required,
        # so the engine can route it to bounded rework. Inconclusive runs still keep only required kinds.
        conclusive_fail = decision_status == "FAIL" and rec["result"] == "FAIL"
        if conclusive_fail or (rec["kind"] in required and (not incomplete or rec["result"] in ("ERROR", "SKIPPED"))):
            ctx.book.add_evidence(ctx.task_id, rec, ctx.producer("security"))
            evs.append(rec)
    if incomplete:
        raise PipelineError("NOT_READY: a mandatory scanner errored or was skipped", decision["reasons"])
    if decision_status == "FAIL" and all(rec["result"] != "FAIL" for rec in evs):
        raise PipelineError("NOT_READY: blocking scan verdict has no required FAIL evidence", decision["reasons"])
    return _save(ctx, before, ctx.engine().verify_security(before, evs))


def review(ctx: Context, review_verdict: dict) -> Task | None:
    """Only CLEAN or FINDINGS advances the candidate-bound review stage."""
    before = _load(ctx)
    if review_verdict["status"] not in ("CLEAN", "FINDINGS"):
        ctx.log.append(("REVIEW", review_verdict["status"]))
        return None                                   # NOT_READY: nothing advances
    if "candidate_sha" in review_verdict and review_verdict["candidate_sha"] != before.candidate_sha:
        raise PipelineError("review verdict is for another candidate")
    if "candidate_sha" in review_verdict:
        _put_artifact(ctx, f"review_{before.candidate_sha}.json", review_verdict)
    ev = _evidence(ctx, kind="review", role="reviewer", cls="agent_verdict", candidate=before.candidate_sha,
                   result="PASS" if review_verdict["status"] == "CLEAN" else "FAIL", criteria=_ac_ids(ctx), payload=review_verdict,
                   job="review")
    return _save(ctx, before, ctx.engine().review(before, [ev]))


def audit(ctx: Context, verdict: dict) -> Task:
    """verdict = auditor JSON {"result": PASS|FAIL|BLOCK, "criteria", "findings", "uncertain"}."""
    before = _load(ctx)
    if not isinstance(verdict, dict) or verdict.get("result") not in ("PASS", "FAIL", "BLOCK") \
            or not isinstance(verdict.get("findings"), list) or not isinstance(verdict.get("uncertain"), list):
        raise PipelineError("NOT_READY: auditor verdict malformed")
    result = verdict["result"]
    if result == "PASS" and verdict["uncertain"]:
        result = "FAIL"                                # uncertain is not PASS
    ev = _evidence(ctx, kind="audit", role="auditor", cls="agent_verdict", candidate=before.candidate_sha,
                   result=result, criteria=_ac_ids(ctx), payload=verdict, job="audit")
    return _save(ctx, before, ctx.engine().audit(before, [ev]))


def verdict(ctx: Context) -> Task:
    before = _load(ctx)
    return _save(ctx, before, ctx.engine().verdict(before))


def cancel(ctx: Context, reason: str) -> Task:
    before = _load(ctx)
    after = ctx.engine().cancel(before, reason)
    auth = _artifact(ctx, "authorization.json")
    ctx.book.revoke(auth["nonce"], auth["authorizer"]["login"], reason)
    return _save(ctx, before, after)


# ---- publication -------------------------------------------------------------------------------

def publication_plan(ctx: Context) -> dict:
    """Rebuild the candidate commit chain from validated changesets; the publisher must reproduce these SHAs."""
    task = _load(ctx)
    allowed = ("SECURITY_VERIFIED", "REVIEWED", "AUDITED", "GO", "READY_FOR_MERGE")
    if ctx.execution_profile == "fast":
        allowed += ("GREEN_VERIFIED",)              # FAST has no security stage before review
    if task.state not in allowed:
        raise PipelineError("publication only after the security gate", [task.state])
    ts = _timestamp(ctx, task)
    tests_tree = cs.apply(ctx.base_tree, _artifact(ctx, "tests_changeset.json"))
    tests_sha = cs.commit_sha(cs.tree_sha(tests_tree), ctx.spec["base_sha"],
                              f"test({ctx.spec['spec_id']}): independent tests", ts)
    if tests_sha != task.tests_sha:
        raise PipelineError("rebuilt test commit differs from the evaluated one")
    chain, sha = [], task.candidate_sha
    while sha != tests_sha:                            # walk attempts back to the test commit
        node = _artifact(ctx, f"candidate_{sha}.json")
        tree = cs.apply(tests_tree, node["changeset"])
        message = f"feat({ctx.spec['spec_id']}): {ctx.spec['title']} (attempt {node['attempt']})"
        if cs.commit_sha(cs.tree_sha(tree), node["parent"], message, ts) != sha:
            raise PipelineError("rebuilt candidate commit differs from the evaluated one", [sha])
        chain.append({"sha": sha, "parent": node["parent"], "message": message, "tree": tree})
        sha = node["parent"]
    chain.reverse()
    return {"branch": f"factory/{ctx.task_id.lower()}", "base_sha": ctx.spec["base_sha"], "tests_sha": tests_sha,
            "tests_message": f"test({ctx.spec['spec_id']}): independent tests", "tests_tree": tests_tree,
            "candidates": chain, "candidate_sha": task.candidate_sha, "final_tree": chain[-1]["tree"],
            "timestamp": ts}


def verify_publication(plan: dict, published_head: str, remote_tree_sha: str) -> list[str]:
    errors = []
    if published_head != plan["candidate_sha"]:
        errors.append("published commit differs from the evaluated candidate")
    if remote_tree_sha != cs.tree_sha(plan["final_tree"]):
        errors.append("published tree differs from the evaluated tree")
    return errors
