"""Load trusted, versioned project and specification contracts from the pinned Core runtime."""
import copy
import os
import re
from dataclasses import dataclass
from pathlib import Path

from factory_governance.canonical import digest, load_strict
from factory_governance.policy import path_is_safe, path_matches
from factory_governance.project import validate_project
from factory_governance.spec import validate_spec, OWNER_EXECUTION_FIELDS
from factory_exec import ExecError
from factory_exec.conventional import validate_contract as validate_conventional
from factory_exec.typescript_regression import CONFIG_NAMES, validate_include
from factory_exec.java_dependencies import JarPin, validate_pins
from factory_exec.java_repository import RepositoryPin, validate_repository_pins
from factory_exec.oracle import validate_tests
from factory_exec.native_packages import source_path_allowed
from factory_pipeline.package_contract import active_packages
from factory_pipeline import PipelineError, StageFailure
from factory_pipeline.changeset import is_test_path
from factory_pipeline.validation_contract import validate_capabilities, validate_target

REGISTRY_DIRECTORY = Path(__file__).resolve().parent / "projects"


def registry_directory() -> Path:
    """The Core registry, or (OPS-02 project context) the project's own `.factory` directory.

    The reusable engine workflow sets FACTORY_REGISTRY_DIR to the absolute
    `.factory` directory of the calling private repository, so private
    project names never enter the public engine. Every contract still passes
    the same Core validators and the code-level ACCREDITED_TOOLCHAINS gate.
    """
    override = os.environ.get("FACTORY_REGISTRY_DIR")
    if override is None:
        return REGISTRY_DIRECTORY
    path = Path(override)
    if (not path.is_absolute() or path.name != ".factory" or path.is_symlink() or not path.is_dir()):
        raise PipelineError("invalid project registry directory")
    return path
TOOLCHAINS = {"python-unittest": ("python", "unittest"),
              "python-pytest": ("python", "pytest"),
              "javascript-jest": ("javascript", "jest"),
              "javascript-vitest": ("javascript", "vitest"),
              "typescript-vitest": ("typescript", "vitest"),
              "php-phpunit": ("php", "phpunit"),
              "java-junit": ("java", "junit")}
# FIX-22 (D17): admission is gated in code, not only by registry data. Only
# toolchains with hosted end-to-end pilot evidence are admitted. The others
# remain experimental executors until a reviewed Core change accredits them.
ACCREDITED_TOOLCHAINS = frozenset({"python-unittest"})
# Execution profiles (v1.1.0), chosen per registry entry:
# - "strict" (default; unchanged behaviour): only ACCREDITED_TOOLCHAINS, with the
#   independent executors and isolated verifiers.
# - "standard" and "fast": any known toolchain, run conventionally (the
#   project's own install, test, type check, lint and build commands) in the OS
#   sandbox without credentials (factory_exec.conventional). Authorization,
#   budget, review, audit, provenance and human merge are unchanged.
#   "fast" differs only by allowing one wave.
EXECUTION_PROFILES = ("fast", "standard", "strict")
MAX_WAVES = {"fast": 1, "standard": 3, "strict": 3}
# STRICT accreditation pilots of a non-accredited toolchain. Disabled: a pilot
# needs an explicit owner authorization and a reviewed Core change that names
# it here, bound to the exact project, repository and specification, so that
# reusing an identifier in another project or repository admits nothing. Shape:
# {"typescript-vitest": {"project": "<id>", "repository": "<owner/name>", "spec_id": "SBX-0003"}}
PILOT_ADMISSIONS: dict[str, dict] = {}


@dataclass(frozen=True)
class RegisteredTask:
    project: dict
    spec: dict
    owner: str
    installation_variable: str
    controller_refs: tuple[str, ...]
    toolchain: str
    tester: dict
    allowed_write: tuple[str, ...]
    reviewer_accreditation: dict | None
    accreditation_pilot: bool = False
    execution_profile: str = "strict"
    conventional: dict | None = None
    audit_enabled: bool = True

    def validate_scope(self, spec: dict) -> None:
        validate_spec(spec, self.project)
        if any(not any(path_matches(pattern, path) for pattern in self.allowed_write)
               for path in spec["scope"]["write"]):
            raise PipelineError("specification write path outside registered project scope")

    def java_pins(self):
        return reviewed_java_pins(self.spec, self.tester, self.toolchain)

    def java_native(self):
        return reviewed_java_native(self.tester, self.java_pins())

    def native_packages(self):
        return active_packages(self.spec, self.tester, self.project["language"])

    def execution_contract(self) -> dict:
        return {"owner": self.owner, "installation_variable": self.installation_variable,
                "toolchain": self.toolchain, "allowed_write": list(self.allowed_write), "tester": self.tester,
                "reviewer_accreditation": self.reviewer_accreditation,
                **({"accreditation_pilot": True} if self.accreditation_pilot else {}),
                **({"execution_profile": self.execution_profile, "conventional": self.conventional,
                    "auditor": self.audit_enabled}
                   if self.execution_profile != "strict" else {})}


def _document(name: str) -> dict:
    if not isinstance(name, str) or not path_is_safe(name) or "/" in name or not name.endswith(".json"):
        raise PipelineError("invalid registered contract path")
    value = load_strict((registry_directory() / name).read_bytes())
    if not isinstance(value, dict):
        raise PipelineError("registered contract must be an object")
    return value


def registered_task(project_id: str, spec_key: str) -> RegisteredTask:
    registry = _document("registry.json")
    if registry.get("schema_version") != "factory.registry/v1":
        raise PipelineError("unsupported project registry")
    try:
        entry = registry["projects"][project_id]
        binding = entry["specifications"][spec_key]
    except KeyError as exc:
        raise PipelineError("unregistered project or specification") from exc
    project, spec = _document(entry["contract"]), _document(binding["path"])
    validate_project(project)
    owner = entry["owner"]
    installation = entry["installation_id_variable"]
    refs = entry["controller_refs"]
    if (owner not in project["human_approval"]["approvers"] or
            not re.fullmatch(r"FACTORY_[A-Z0-9_]+_INSTALLATION_ID", installation)
            and installation != "FACTORY_APP_INSTALLATION_ID" or
            not isinstance(refs, list) or not refs or
            any(not isinstance(ref, str) or not ref.startswith("refs/heads/") for ref in refs)):
        raise PipelineError("invalid registered project authority")
    toolchain = entry["toolchain"]
    if toolchain not in TOOLCHAINS or TOOLCHAINS[toolchain][0] != project["language"]:
        raise PipelineError("registered toolchain has no independent cloud executor")
    profile = entry.get("execution_profile", "strict")
    if profile not in EXECUTION_PROFILES:
        raise PipelineError("invalid execution profile")
    pilot = entry.get("accreditation_pilot", False)
    if type(pilot) is not bool:
        raise PipelineError("invalid accreditation pilot flag")
    conventional = None
    # The Auditor (MiMo) is mandatory in STRICT, never used in FAST, and opt-in in STANDARD.
    audit = entry.get("auditor", profile != "fast" and profile == "strict")
    if type(audit) is not bool or (profile == "strict" and not audit) or (profile == "fast" and audit):
        raise PipelineError("invalid Auditor setting for the execution profile")
    if profile != "strict":
        # FAST/STANDARD: conventional execution of any known toolchain; no
        # accreditation, and no STRICT-only pilot or isolated-regression binding.
        if pilot or (isinstance(binding, dict) and "regression_include" in binding):
            raise PipelineError("STRICT pilot settings in a conventional profile")
        try:
            conventional = validate_conventional(entry.get("conventional"), project["language"])
        except ExecError as exc:
            raise PipelineError("invalid conventional execution contract") from exc
    elif toolchain in ACCREDITED_TOOLCHAINS:
        if pilot or "conventional" in entry:
            raise PipelineError("accreditation pilot or conventional contract on an accredited toolchain")
    else:
        admission = PILOT_ADMISSIONS.get(toolchain)
        if not (pilot and isinstance(admission, dict) and "conventional" not in entry
                and admission.get("project") == project_id
                and admission.get("repository") == project["repository"]
                and admission.get("spec_id") == spec.get("spec_id")
                and isinstance(binding, dict) and "regression_include" in binding
                and "native_packages" not in binding and not spec.get("dependencies")):
            raise PipelineError("NOT_READY: registered toolchain is not accredited", [toolchain])
    reviewed_java_pins(spec, binding, toolchain)
    allowed = entry["allowed_write"]
    if not isinstance(allowed, list) or not allowed or any(not path_is_safe(path) for path in allowed):
        raise PipelineError("invalid registered write scope")
    registration = RegisteredTask(project, spec, owner, installation, tuple(refs), entry["toolchain"], binding,
                                  tuple(allowed), entry.get("reviewer_accreditation"), pilot, profile,
                                  conventional, audit)
    registration.validate_scope(spec)
    fragments_dir = entry.get("status_fragments") if profile != "strict" else None
    if "status_fragments" in entry and (profile == "strict" or not isinstance(fragments_dir, str)
                                        or not re.fullmatch(r"(?:[A-Za-z0-9_-]+/){1,6}", fragments_dir)):
        raise PipelineError("invalid status fragment directory")
    validate_binding(spec, binding, project["language"], fragments_dir)
    validate_target(project, spec)
    return registration

def reviewed_java_native(binding, oracle_pins):
    """Validate a native regression closure, including every oracle JAR."""
    if "java_native" not in binding:
        return None
    native = binding["java_native"]
    if (not isinstance(native, dict) or set(native) != {"manager", "repository"}
            or native["manager"] not in ("maven", "gradle")
            or not isinstance(native["repository"], list)
            or any(not isinstance(row, dict) or set(row) !=
                   {"group", "artifact", "version", "kind", "sha256", "size"}
                   for row in native["repository"])):
        raise PipelineError("invalid reviewed native Java binding")
    pins = tuple(RepositoryPin(**row) for row in native["repository"])
    try:
        validate_repository_pins(pins)
    except ExecError as exc:
        raise PipelineError("invalid reviewed native Java inventory") from exc
    binaries = {(p.group, p.artifact, p.version, p.sha256, p.size) for p in pins if p.kind == "jar"}
    if any((p.group, p.artifact, p.version, p.sha256, p.size) not in binaries for p in oracle_pins):
        raise PipelineError("native Java inventory omits an exact oracle dependency")
    return native["manager"], pins


def reviewed_java_pins(spec, binding, toolchain):
    """Bind every approved JAR byte identity into the human-authorized spec."""
    rows = binding.get("java_dependencies", [])
    if "native_packages" in binding:
        if toolchain not in TOOLCHAINS or "java_dependencies" in binding or "java_native" in binding:
            raise PipelineError("incompatible native dependency contracts")
        active_packages(spec, binding, TOOLCHAINS[toolchain][0])
        return ()
    if toolchain != "java-junit":
        if ("java_dependencies" in binding or "java_native" in binding
                or (toolchain != "python-unittest" and spec.get("dependencies") != [])):
            raise PipelineError("cloud executor supports standard-library tasks only")
        return ()
    if not isinstance(rows, list) or any(not isinstance(row, dict) or set(row) !=
            {"group", "artifact", "version", "sha256", "size"} for row in rows):
        raise PipelineError("invalid reviewed Java dependency binding")
    pins = tuple(JarPin(**row) for row in rows)
    try:
        validate_pins(pins)
    except ExecError as exc:
        raise PipelineError("invalid reviewed Java dependency binding") from exc
    # Include order as it affects classpath resolution. No mutable external
    # dependency registry or resolution output can alter this approved list.
    expected = [f"maven:{pin.coordinate}:sha256:{pin.sha256}:{pin.size}" for pin in pins]
    native = reviewed_java_native(binding, pins)
    if native is not None:
        expected.append("java-native:" + digest(binding["java_native"]))
    if spec.get("dependencies") != expected:
        raise PipelineError("specification does not authorize exact Java dependency closure")
    return pins


def validate_binding(spec: dict, binding: dict, language="python", status_fragments: str | None = None) -> None:
    """Constrain the reviewed function-oracle execution contract."""
    if (not isinstance(binding, dict) or set(binding) - {"path", "test_module", "test_function", "boundary_inputs", "java_dependencies", "java_native", "native_packages", "regression_include"}
            or not {"path", "test_module", "test_function"} <= set(binding)):
        raise PipelineError("invalid registered execution binding")
    if ("java_dependencies" in binding or "java_native" in binding) and language != "java":
        raise PipelineError("Java dependencies require Java oracle")
    if language == "java":
        reviewed_java_pins(spec, binding, "java-junit")
    module, function = binding["test_module"], binding["test_function"]
    target = spec.get("oracle_target")
    if target is not None and (module != target["module"] or function != target["function"]):
        raise PipelineError("registered binding differs from human-authorized target")
    if not isinstance(function, str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,63}", function):
        raise PipelineError("invalid registered oracle target")
    example = {"schema_version": "factory.oracle-tests/v1", "language": language,
               "module": module, "cases": [{"id": "T-1", "criterion": "AC-1",
                                             "function": function, "expect": {"return": None}}]}
    if validate_tests(example, languages=(language,)):
        raise PipelineError("invalid registered oracle target")
    source = module.replace(".", "/") + ".py" if language == "python" else module
    writes = spec["scope"]["write"]
    extensions = {"python": (".py",), "javascript": (".js", ".mjs", ".cjs"),
                  "typescript": (".ts", ".mts", ".cts"), "php": (".php",),
                  "java": (".java",)}.get(language, ())
    if (source not in writes or is_test_path(source)
            or not any(is_test_path(path) and path.endswith(extensions) and not any(c in path for c in "*?")
                       for path in writes)):
        raise PipelineError("oracle target or independent test path not in exact write scope")
    fragments = [path for path in writes if status_fragments and path.startswith(status_fragments)
                 and path.endswith(".md") and "/" not in path[len(status_fragments):]]
    if len(fragments) > 1:
        raise PipelineError("a task writes at most one status fragment")
    if language != "python" and any(path not in fragments and (
                                        not path.endswith(extensions) or any(c in path for c in "*?")
                                        or "node_modules" in path.split("/")
                                        or any(part.startswith(".") for part in path.split("/")))
                                    for path in writes):
        raise PipelineError("non-Python task may only change explicit source and test files")
    if language in ("javascript", "typescript") and any(CONFIG_NAMES.fullmatch(path.split("/")[-1])
                                                        for path in writes):
        # The Core harness ignores project configuration, and no task may write it.
        raise PipelineError("task may not change test framework configuration")
    if "regression_include" in binding:
        if language != "typescript":
            raise PipelineError("declared regression scope requires the TypeScript executor")
        try:
            patterns = validate_include(binding["regression_include"])
        except ExecError as exc:
            raise PipelineError("invalid declared regression scope") from exc
        if any(is_test_path(path) and not any(path_matches(pattern, path) for pattern in patterns)
               for path in writes):
            raise PipelineError("independent test path outside the declared regression scope")
    if language == "java" and any(
            not path.startswith(("src/main/java/", "src/test/java/"))
            or (is_test_path(path) and not path.startswith("src/test/java/"))
            for path in writes):
        raise PipelineError("Java binding requires explicit main/test source paths")
    if language == "php" and (
            not source.startswith("src/") or any(
                not path.startswith("tests/") or not path.endswith("Test.php")
                for path in writes if is_test_path(path))
            or any(path.startswith("vendor/") or "/vendor/" in path for path in writes)):
        raise PipelineError("PHP binding requires src/ functions and tests/*Test.php")
    native = active_packages(spec, binding, language)
    if native is not None and (not source.startswith("src/") or
            any(not source_path_allowed(path, native.manager) or
                (is_test_path(path) and not path.startswith("tests/")) for path in writes)):
        raise PipelineError("native package execution requires explicit src/tests source-only paths")
    boundaries = binding.get("boundary_inputs", {})
    criteria = {case["id"] for case in spec["acceptance_criteria"]}
    if (not isinstance(boundaries, dict) or not set(boundaries) <= criteria
            or any(not isinstance(value, str) or len(value.encode("utf-8")) > 4096
                   for value in boundaries.values())):
        raise PipelineError("invalid registered boundary inputs")


def verify_oracle_binding(oracle: dict, binding: dict, language="python") -> None:
    """Called only after strict oracle schema and criterion-coverage validation."""
    if (oracle.get("language") != language or oracle["module"] != binding["test_module"]
            or any(case["function"] != binding["test_function"] for case in oracle["cases"])):
        raise StageFailure("tester_oracle_target", "invalid", "oracle target differs from registered execution contract")
    for criterion, expected in binding.get("boundary_inputs", {}).items():
        if not any(case["criterion"] == criterion and case.get("args") == [expected]
                   and not case.get("kwargs") for case in oracle["cases"]):
            raise StageFailure("tester_boundary_input", "invalid", "oracle omitted registered literal boundary input")


def prepare_registration(project_id: str, example: str, spec_key: str, proposal: dict, *,
                         expected_issue: int, expected_base: str, test_module: str,
                         test_function: str, boundary_inputs: dict | None = None,
                         java_dependencies: list | None = None, java_native: dict | None = None,
                         native_packages: dict | None = None, oracle_mode: str | None = None,
                         coverage_contract: dict | None = None) -> dict:
    """Return a proposed append-only registry edit; never write files or grant execution authority.

    The supervisor supplies the independently reviewed oracle binding and current
    issue/base. A subsequent trusted Core commit and owner authorization remain
    necessary. Questions or an edited proposal without its matching digest fail.
    """
    registration = registered_task(project_id, example)
    if not isinstance(spec_key, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,79}", spec_key):
        raise PipelineError("invalid new specification selector")
    if (not isinstance(proposal, dict)
            or set(proposal) != {"spec", "spec_digest", "definition_of_ready", "definition_of_done"}):
        raise PipelineError("registration requires a complete validated Architect proposal")
    for field in ("definition_of_ready", "definition_of_done"):
        values = proposal[field]
        if (not isinstance(values, list) or not 1 <= len(values) <= 20
                or any(not isinstance(item, str) or not 1 <= len(item.strip()) <= 500 for item in values)):
            raise PipelineError("invalid proposal checklist")
    spec = copy.deepcopy(proposal["spec"])
    registration.validate_scope(spec)
    if OWNER_EXECUTION_FIELDS.intersection(spec):
        raise PipelineError("execution controls cannot originate in the Architect proposal")
    if digest(spec) != proposal["spec_digest"]:
        raise PipelineError("proposal specification digest mismatch")
    if oracle_mode is not None:
        spec["oracle_target"] = {"module": test_module, "function": test_function, "mode": oracle_mode}
    if coverage_contract is not None:
        spec["coverage_contract"] = copy.deepcopy(coverage_contract)
    registration.validate_scope(spec)
    validate_capabilities(registration.project, spec)
    validate_target(registration.project, spec)
    if (type(expected_issue) is not int or expected_issue < 1
            or spec["source_issue"]["number"] != expected_issue or spec["base_sha"] != expected_base):
        raise PipelineError("proposal issue or base differs from reviewed input")
    if any(any(ch in path for ch in "*?") for path in spec["scope"]["write"]):
        raise PipelineError("new specifications require exact writable paths")
    registry = copy.deepcopy(_document("registry.json"))
    entry = registry["projects"][project_id]
    if spec_key in entry["specifications"]:
        raise PipelineError("specification selector already registered")
    name = spec["spec_id"] + ".json"
    used = {"registry.json"}
    for project in registry["projects"].values():
        used.add(project["contract"].casefold())
        used.update(binding["path"].casefold() for binding in project["specifications"].values())
    if name.casefold() in used or (registry_directory() / name).exists():
        raise PipelineError("specification identifier already registered")
    binding = {"path": name, "test_module": test_module, "test_function": test_function,
               "boundary_inputs": {} if boundary_inputs is None else copy.deepcopy(boundary_inputs)}
    if java_dependencies is not None:
        binding["java_dependencies"] = copy.deepcopy(java_dependencies)
    if java_native is not None:
        binding["java_native"] = copy.deepcopy(java_native)
    if native_packages is not None:
        binding["native_packages"] = copy.deepcopy(native_packages)
    reviewed_java_pins(spec, binding, registration.toolchain)
    validate_binding(spec, binding, registration.project["language"])
    entry["specifications"][spec_key] = binding
    return {"registry": registry, "specification": spec, "specification_path": name,
            "project_digest": digest(registration.project), "spec_digest": digest(spec),
            "binding_digest": digest(binding)}
