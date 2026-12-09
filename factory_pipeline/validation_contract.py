"""Trusted pipeline admission checks; no synthetic validation evidence.

The governance policy remains authoritative. Reject a contract before
reserving a nonce or dispatching a provider if the hosted pipeline cannot
produce all of its required evidence. Oracle target intent, when explicit,
is part of the human-authorized specification digest.
"""
from factory_exec.oracle import validate_tests
from factory_exec.coverage_worker import METRIC, CoverageRefused, prepare
from factory_governance.policy import CORE_POLICY
from factory_pipeline import PipelineError
from factory_pipeline.changeset import is_test_path

# Only evidence kinds actually produced at their required stage.
PRODUCED_KINDS = frozenset({
    "red_tests", "green_tests", "regression", "gitleaks", "semgrep",
    "osv_scanner", "zizmor", "review", "audit",
})


def validate_capabilities(project, spec):
    required = set(project["required_validations"])
    profile_minimum = set(CORE_POLICY["required_validations"][spec["profile"]])
    available = PRODUCED_KINDS
    if "coverage_contract" in spec:
        validate_coverage_scope(project, spec)
        if "coverage" not in required:
            raise PipelineError("NOT_READY: coverage contract requires project coverage validation")
        available = available | {"coverage"}
    missing = (required | profile_minimum) - available
    if missing:
        raise PipelineError("NOT_READY: required validation has no accredited evidence producer",
                            sorted(missing))
    if profile_minimum - required:
        raise PipelineError("NOT_READY: project contract omits specification profile requirements",
                            sorted(profile_minimum - required))


def source_path(module, language):
    return module.replace(".", "/") + ".py" if language == "python" else module


def validate_target(project, spec, base_tree=None):
    target = spec.get("oracle_target")
    if target is None:
        return
    language = project["language"]
    example = {"schema_version": "factory.oracle-tests/v1", "language": language,
               "module": target["module"], "cases": [
                   {"id": "T-1", "criterion": "AC-1", "function": target["function"],
                    "expect": {"return": None}}]}
    if validate_tests(example, languages=(language,)):
        raise PipelineError("NOT_READY: invalid authorized oracle target")
    path = source_path(target["module"], language)
    if path not in spec["scope"]["write"] or is_test_path(path):
        raise PipelineError("NOT_READY: oracle target outside exact source write scope")
    # Java's worker reports a missing overload for the supplied argument types,
    # not necessarily an absent method name. Do not equate these.
    if language == "java" and target["mode"] == "new_function":
        raise PipelineError("NOT_READY: Java new-function intent requires an accredited signature contract")
    if base_tree is not None:
        exists = path in base_tree
        if exists == (target["mode"] == "new_module"):
            raise PipelineError("NOT_READY: authorized oracle target mode contradicts base module presence")


def validate_coverage_scope(project, spec, base_tree=None, candidate_tree=None):
    contract, target = spec.get("coverage_contract"), spec.get("oracle_target")
    if (project["language"] != "python" or project["adapter"] != "python"
            or not isinstance(contract, dict) or set(contract) != {"metric", "minimum_percent"}
            or contract["metric"] != METRIC or type(contract["minimum_percent"]) is not int
            or not 80 <= contract["minimum_percent"] <= 100 or target is None):
        raise PipelineError("NOT_READY: no accredited evidence producer for this coverage contract")
    validate_target(project, spec, base_tree)
    path = source_path(target["module"], "python")
    parts = target["module"].split(".")
    initializers = {"/".join(parts[:i]) + "/__init__.py" for i in range(1, len(parts))}
    writes = set(spec["scope"]["write"])
    tests = {p for p in writes if p.startswith("tests/") and p.endswith(".py") and is_test_path(p)}
    if not tests or any("*" in p or "?" in p for p in writes) or writes - ({path} | initializers | tests):
        raise PipelineError("NOT_READY: coverage requires exact single-module source scope and Python tests")
    if spec["dependencies"]:
        raise PipelineError("NOT_READY: coverage subset supports no application dependencies")
    if base_tree is not None:
        if any(base_tree.get(p, b"") != b"" for p in initializers):
            raise PipelineError("NOT_READY: coverage requires empty package initializers")
        source = base_tree.get(path, b"")
        if source:
            try:
                prepare(source)
            except (CoverageRefused, ValueError, RecursionError, MemoryError) as exc:
                raise PipelineError("NOT_READY: base source outside accredited pure Python coverage subset") from exc
    if candidate_tree is not None:
        if any(candidate_tree.get(p, b"") != b"" for p in initializers):
            raise PipelineError("NOT_READY: coverage cannot omit package initialization code")
        if any(base_tree.get(p) != candidate_tree.get(p) for p in set(base_tree) | set(candidate_tree)
               if p not in ({path} | initializers | tests)):
            raise PipelineError("NOT_READY: coverage cannot omit changed production source")
        if path not in candidate_tree:
            raise PipelineError("NOT_READY: coverage target missing")
    return path


def verify_target(spec, oracle):
    target = spec.get("oracle_target")
    if target is not None and (oracle["module"] != target["module"]
            or any(case["function"] != target["function"] for case in oracle["cases"])):
        raise PipelineError("oracle differs from human-authorized target")


def oracle_input_errors(spec, oracle):
    """Inputs of an oracle that are not bound to the human-authorized criteria.

    Every case states its call arguments explicitly: an executor would otherwise
    call the target with none, so cases expecting an exception pass vacuously and
    the others can never pass (CEAC-0107). When the specification declares the
    literal arguments of a criterion, every case of that criterion uses exactly
    them, compared as canonical JSON (true is not 1), and no keyword arguments.
    """
    from factory_governance import GovernanceError
    from factory_governance.canonical import canonical_bytes

    def same(first, second):
        try:
            return canonical_bytes(first) == canonical_bytes(second)
        except GovernanceError:                 # e.g. a float: never equal to declared literal JSON
            return False

    declared = {ac["id"]: ac["args"] for ac in spec["acceptance_criteria"] if "args" in ac}
    errors = []
    for case in oracle["cases"]:
        if "args" not in case:
            errors.append(f"{case['id']}: args missing (use [] for a call without arguments)")
        elif case["criterion"] in declared and (
                case.get("kwargs") or not same(case["args"], declared[case["criterion"]])):
            errors.append(f"{case['id']}: args differ from {case['criterion']}")
    return errors


def classify_missing(project, spec, base_tree, tree, oracle, results):
    """Allow only the expected kind of absence on the unchanged authorized base.

    Legacy specifications retain the original new-module allowance, but cannot
    authorize new-function absence implicitly. Every missing result must match
    the authorized absence kind; import and infrastructure errors stay errors.
    """
    validate_target(project, spec, base_tree)
    verify_target(spec, oracle)
    path = source_path(oracle["module"], oracle["language"])
    if path not in spec["scope"]["write"] or is_test_path(path):
        return False
    if (path in base_tree) != (path in tree) or tree.get(path) != base_tree.get(path):
        raise PipelineError("NOT_READY: Tester changed the oracle source")
    target = spec.get("oracle_target")
    mode = target["mode"] if target is not None else "new_module"
    if mode == "new_module" and path not in base_tree:
        expected = "module not found"
    elif mode == "new_function" and path in base_tree:
        expected = "function not found"
    else:
        return False
    return all(r.status != "missing" or r.detail == expected for r in results)
