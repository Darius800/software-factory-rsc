"""Evaluate candidate responses against private expectations in the supervisor.

Each candidate process receives one public input. Its output is untrusted
functional data. Test cases, comparisons and verdicts stay in this process.
"""

import builtins
import json
import os
import re
import shutil
import queue
import subprocess
import sys
import threading
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from factory_exec import ExecError
from factory_exec.java_dependencies import load_java_dependencies

SCHEMA_VERSION = "factory.oracle-tests/v1"
_IDENT = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}")
_MODULE = re.compile(r"[A-Za-z_][A-Za-z0-9_]{0,63}(\.[A-Za-z_][A-Za-z0-9_]{0,63}){0,5}")
WORKER = Path(__file__).resolve().parent / "oracle_worker.py"
MAX_CASES = 200
MAX_LINE = 1024 * 1024
MAX_REQUEST = 8192
# Protocol v2 (FIX-22). Candidate code shares the worker process, so the
# worker's stdout also carries candidate output. Only complete lines that start
# with FRAME are protocol; every other line is discarded, up to MAX_STREAM.
FRAME = b"\x1eFACTORY-ORACLE/2 "
INVOKING = FRAME + b"invoking"
RESULT = FRAME + b"result "
MAX_STREAM = 4 * 1024 * 1024
EXIT_GRACE = 2.0
# A worker that started the target and produced no result before its deadline.
TIMEOUT_DETAIL = "timed out after invocation"
BUDGET_DETAIL = "acceptance time budget exhausted"
# Aggregate wall-clock limit for one acceptance run, below the 20-minute stage
# job limit together with regression and coverage.
ACCEPTANCE_BUDGET = 480.0
MAX_PORTABLE_DEPTH = 32


_FILE_MODULE = re.compile(r"[A-Za-z0-9_][A-Za-z0-9_-]{0,63}(?:/[A-Za-z0-9_][A-Za-z0-9_-]{0,63}){0,7}\.(?:mjs|cjs|js|mts|cts|ts|php|java)")
_POLYGLOT = {"javascript": (".mjs", ".cjs", ".js"), "typescript": (".mts", ".cts", ".ts"),
             "php": (".php",), "java": (".java",)}
_JAVA_MODULE = re.compile(r"src/main/java/(?:[A-Za-z_][A-Za-z0-9_]{0,63}/){0,5}[A-Za-z_][A-Za-z0-9_]{0,63}\.java")


def _java_scalar(value: Any) -> bool:
    return value is None or isinstance(value, (str, bool)) or (
        type(value) is int and -(2**53 - 1) <= value <= 2**53 - 1)


def _scalar_string(value: str) -> bool:
    # A lone surrogate has no UTF-8 form: PHP and Java cannot receive it.
    return not any(0xD800 <= ord(char) <= 0xDFFF for char in value)


def _portable_value(value: Any, depth: int = 0, *, php: bool = False) -> bool:
    # Both runtimes must preserve the exact JSON input, without integer rounding.
    if depth > MAX_PORTABLE_DEPTH:
        return False
    if value is None or isinstance(value, bool):
        return True
    if isinstance(value, str):
        return _scalar_string(value)
    if type(value) is int:
        return -(2**53 - 1) <= value <= 2**53 - 1
    if isinstance(value, list):
        return all(_portable_value(item, depth + 1, php=php) for item in value)
    if isinstance(value, dict):
        # PHP decodes objects as arrays: an empty or integer-keyed object would
        # come back as a list, so it is not a portable PHP value.
        if php and (not value or any(re.fullmatch(r"-?(0|[1-9][0-9]*)", key) for key in value
                                     if isinstance(key, str))):
            return False
        return all(isinstance(key, str) and _scalar_string(key) and _portable_value(item, depth + 1, php=php)
                   for key, item in value.items())
    return False


def validate_tests(doc: Any, *, languages: tuple[str, ...] = ("python",)) -> list[str]:
    errors = []
    if not isinstance(doc, dict) or set(doc) != {"schema_version", "language", "module", "cases"}:
        return ["oracle tests: fields must be exactly schema_version, language, module, cases"]
    language = doc["language"]
    if (doc["schema_version"] != SCHEMA_VERSION or not isinstance(language, str)
            or language not in languages or language not in ("python", *_POLYGLOT)):
        errors.append("oracle tests: unsupported schema or language")
    module = doc["module"]
    if (not isinstance(module, str) or
            (not _MODULE.fullmatch(module) if language == "python" else
             not _FILE_MODULE.fullmatch(module) or
             not module.endswith(_POLYGLOT.get(language, ()) if isinstance(language, str) else ()))):
        errors.append("oracle tests: bad module name")
    if (language == "python" and isinstance(module, str)
            and module.split(".")[0] in (sys.stdlib_module_names | {"__main__"})):
        # The isolated worker imports trusted stdlib modules for its protocol.
        # Reject shadowing at registration, rather than authorize an oracle
        # that could resolve a cached or built-in module instead of the target.
        errors.append("oracle tests: reserved Python module name")
    if language == "java" and (not isinstance(module, str) or not _JAVA_MODULE.fullmatch(module)):
        errors.append("oracle tests: Java source must be under src/main/java")
    cases = doc["cases"]
    if not isinstance(cases, list) or not 1 <= len(cases) <= MAX_CASES:
        return errors + [f"oracle tests: 1..{MAX_CASES} cases required"]
    ids = set()
    for i, c in enumerate(cases):
        where = f"cases[{i}]"
        if not isinstance(c, dict) or not set(c) <= {"id", "criterion", "function", "args", "kwargs", "expect"} \
                or not {"id", "criterion", "function", "expect"} <= set(c):
            errors.append(f"{where}: bad fields")
            continue
        case_id = c["id"]
        if not isinstance(case_id, str) or not re.fullmatch(r"T-[1-9][0-9]{0,3}", case_id) or case_id in ids:
            errors.append(f"{where}: id must be unique T-n")
        else:
            ids.add(case_id)
        if not re.fullmatch(r"AC-[1-9][0-9]{0,3}", str(c["criterion"])):
            errors.append(f"{where}: criterion must be AC-n")
        if not isinstance(c["function"], str) or not _IDENT.fullmatch(c["function"]) or c["function"].startswith("_"):
            errors.append(f"{where}: function must be a public identifier")
        if not isinstance(c.get("args", []), list) or not isinstance(c.get("kwargs", {}), dict):
            errors.append(f"{where}: args must be a list and kwargs an object")
        e = c["expect"]
        if not (isinstance(e, dict) and len(e) == 1 and ("return" in e or
                                                         ("raises" in e and isinstance(e["raises"], str)
                                                          and _IDENT.fullmatch(e["raises"])))):
            errors.append(f"{where}: expect must be {{return: value}} or {{raises: ExceptionName}}")
        if isinstance(language, str) and language in _POLYGLOT:
            if c.get("kwargs"):
                errors.append(f"{where}: positional arguments only")
            try:
                php = language == "php"
                if not _portable_value(c.get("args", []), php=php) or not _portable_value(e, php=php):
                    errors.append(f"{where}: unsupported portable JSON value")
            except RecursionError:
                errors.append(f"{where}: excessive input nesting")
            if language == "java" and (
                    not isinstance(c.get("args", []), list)
                    or not all(_java_scalar(value) for value in c.get("args", []))
                    or isinstance(e, dict) and "return" in e and not _java_scalar(e["return"])):
                errors.append(f"{where}: Java oracle supports scalar values only")
        try:
            json.dumps(c, allow_nan=False)
        except (ValueError, TypeError, RecursionError):
            errors.append(f"{where}: invalid JSON value")
    return errors


@dataclass
class CaseResult:
    id: str
    criterion: str
    status: str        # pass | fail | missing | error
    detail: str = ""


def _same(a: Any, b: Any) -> bool:
    return json.dumps(a, sort_keys=True, allow_nan=False) == json.dumps(b, sort_keys=True, allow_nan=False)


def judge(case: dict, response: dict) -> CaseResult:
    out, exp = response.get("outcome"), case["expect"]
    if out == "missing":
        return CaseResult(case["id"], case["criterion"], "missing", f"{response.get('what')} not found")
    # Functional outcomes that can never equal a portable expectation.
    if out == "timeout" and set(response) == {"outcome"}:
        return CaseResult(case["id"], case["criterion"], "fail", TIMEOUT_DETAIL)
    if out == "nonportable":
        kind = response.get("kind")
        if set(response) != {"outcome", "kind"} or not isinstance(kind, str):
            return CaseResult(case["id"], case["criterion"], "error", "invalid response")
        return CaseResult(case["id"], case["criterion"], "fail", f"non-portable result: {kind[:40]}")
    if out == "return" and set(response) != {"outcome", "value"}:
        out = "invalid response"
    if out == "raises" and (not isinstance(response.get("mro"), list) or
                            not all(isinstance(name, str) for name in response["mro"])):
        out = "invalid response"
    if out not in ("return", "raises"):
        return CaseResult(case["id"], case["criterion"], "error", f"{out}: {response.get('what', '')}"[:200])
    if "return" in exp:
        if out == "return" and _same(response.get("value"), exp["return"]):
            return CaseResult(case["id"], case["criterion"], "pass")
        got = f"raised {response.get('type')}" if out == "raises" else "returned a different value"
        return CaseResult(case["id"], case["criterion"], "fail", got)
    if out == "raises" and exp["raises"] in (response.get("mro") or []):
        return CaseResult(case["id"], case["criterion"], "pass")
    return CaseResult(case["id"], case["criterion"], "fail", f"expected {exp['raises']}")


# Built-in exception classes of the trusted supervisor interpreter (T1).
_PYTHON_BUILTIN_EXCEPTIONS = {name: value for name, value in vars(builtins).items()
                              if isinstance(value, type) and issubclass(value, BaseException)}
LINEAGE_AMBIGUOUS = "ambiguous exception lineage"


def python_lineage_error(mro: Any) -> str | None:
    """Check a reported Python exception lineage against the real built-in classes.

    The worker shares its process with candidate code, so a candidate can write
    its own result frame (trust model T1). This check makes such a frame no
    more powerful than legitimate behaviour: the built-in names it reports must
    be exactly the method resolution order of one real built-in exception class.
    A lineage that cannot exist is "impossible". A lineage that joins unrelated
    built-in families (a class that is both ValueError and TypeError, for
    example) is "ambiguous": it could satisfy unrelated expectations at once.
    Names prefixed with "~" (impersonating classes) and custom names are not
    built-in and are ignored here. Returns None, "impossible" or LINEAGE_AMBIGUOUS.
    """
    if not isinstance(mro, list) or not 1 <= len(mro) <= 64 or not all(isinstance(n, str) for n in mro):
        return "impossible"
    named = [name for name in mro if name in _PYTHON_BUILTIN_EXCEPTIONS or name == "object"]
    classes = [_PYTHON_BUILTIN_EXCEPTIONS[name] for name in named if name != "object"]
    if not classes or len(set(classes)) != len(classes):
        return "impossible"
    maximal = [c for c in classes if not any(o is not c and issubclass(o, c) for o in classes)]
    if len(maximal) != 1:
        return LINEAGE_AMBIGUOUS
    if named != [c.__name__ for c in maximal[0].__mro__]:
        return "impossible"
    return None


def _python_response(case: dict, response: dict) -> CaseResult | None:
    """Supervisor-side plausibility of a Python worker response (T1)."""
    if response.get("outcome") != "raises":
        return None
    problem = python_lineage_error(response.get("mro"))
    if problem == LINEAGE_AMBIGUOUS:
        return CaseResult(case["id"], case["criterion"], "fail", LINEAGE_AMBIGUOUS)
    if problem:
        return CaseResult(case["id"], case["criterion"], "error", "impossible exception lineage")
    return None


# Built-in error constructors of JavaScript. Every one except Error derives
# directly from Error; JavaScript has single inheritance.
JS_BUILTIN_ERRORS = ("Error", "TypeError", "RangeError", "SyntaxError", "ReferenceError", "EvalError",
                     "URIError", "AggregateError")


def js_lineage_error(mro: Any) -> str | None:
    """Check a reported JS/TS prototype chain against the real built-in errors (T1).

    The worker shares its process with candidate code, so the frame is
    candidate-controlled. The built-in names it reports must be the chain of one
    real built-in error, ending in Object: [Error, Object] or [X, Error, Object].
    Two built-in families at once (a chain that could satisfy unrelated
    expectations) is LINEAGE_AMBIGUOUS; any other malformed chain is
    "impossible". Custom names and "~" impersonations are not built-in and are
    ignored. Returns None, "impossible" or LINEAGE_AMBIGUOUS.
    """
    if (not isinstance(mro, list) or not 2 <= len(mro) <= 32 or not all(isinstance(n, str) for n in mro)
            or mro[-1] != "Object"):
        return "impossible"
    named = [name for name in mro if name in JS_BUILTIN_ERRORS]
    if mro.count("Object") != 1 or len(set(named)) != len(named) or not named or named[-1] != "Error":
        return "impossible"
    if named == ["Error"] or (len(named) == 2 and named[0] != "Error"):
        return None
    return LINEAGE_AMBIGUOUS


def _js_response(case: dict, response: dict) -> CaseResult | None:
    """Supervisor-side plausibility of a JavaScript or TypeScript worker response (T1)."""
    if response.get("outcome") != "raises":
        return None
    problem = js_lineage_error(response.get("mro"))
    if problem == LINEAGE_AMBIGUOUS:
        return CaseResult(case["id"], case["criterion"], "fail", LINEAGE_AMBIGUOUS)
    if problem:
        return CaseResult(case["id"], case["criterion"], "error", "impossible exception lineage")
    return None


def _evaluate(sandbox: Any, case: dict, argv: list[str], call_timeout: float, deadline: float,
              check=None) -> CaseResult:
    """Run one case within both its own timeout and the remaining aggregate budget."""
    failure = CaseResult(case["id"], case["criterion"], "error", "invalid or incomplete candidate response")
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        return CaseResult(case["id"], case["criterion"], "error", BUDGET_DETAIL)
    clipped = remaining < call_timeout
    try:
        response = _candidate_response(sandbox, argv, min(call_timeout, remaining))
    except (ExecError, OSError, ValueError, TypeError, RecursionError):
        return failure
    if not isinstance(response, dict):
        return failure
    if clipped and response == {"outcome": "timeout"}:
        # The budget, not the case's own timeout, stopped this case.
        return CaseResult(case["id"], case["criterion"], "error", BUDGET_DETAIL)
    if check is not None:
        refused = check(case, response)
        if refused is not None:
            return refused
    return judge(case, response)


def run_oracle(sandbox: Any, tests: dict, python: str = "/usr/bin/python3", call_timeout: float = 10.0, *,
               budget: float = ACCEPTANCE_BUDGET) -> list[CaseResult]:
    errors = validate_tests(tests)
    if errors:
        raise ExecError("oracle tests invalid", errors)
    worker = sandbox.load_trusted("oracle_worker.py", WORKER.read_bytes())
    deadline = time.monotonic() + budget
    results = []
    for case in tests["cases"]:
        request = json.dumps({key: case[key] for key in ("function", "args", "kwargs") if key in case})
        if len(request) > MAX_REQUEST:
            results.append(CaseResult(case["id"], case["criterion"], "error", "invalid or incomplete candidate response"))
            continue
        argv = [python, "-I", "-S", str(worker), str(sandbox.work), tests["module"], request]
        results.append(_evaluate(sandbox, case, argv, call_timeout, deadline, _python_response))
    return results


def run_polyglot_oracle(sandbox: Any, tests: dict, call_timeout: float = 10.0, *,
                        java_pins=(), java_artifacts=None, java_sources=(),
                        budget: float = ACCEPTANCE_BUDGET, interpreter: str | None = None) -> list[CaseResult]:
    """Experimental JS/TS/PHP/Java acceptance executor; not an active controller binding.

    Use only fixed, supervisor-resolved interpreters and Core-owned workers.
    Expected values never enter the sandbox. Each process sees one input.
    """
    errors = validate_tests(tests, languages=tuple(_POLYGLOT))
    if errors:
        raise ExecError("oracle tests invalid", errors)
    language = tests["language"]
    if language != "java" and (java_pins or java_artifacts is not None or java_sources):
        raise ExecError("Java dependencies or sources supplied to another oracle")
    tool, filename = {"javascript": ("node", "oracle_worker.mjs"),
                      "typescript": ("node", "oracle_worker.mjs"),
                      "php": ("php", "oracle_worker.php"),
                      "java": ("python3", "oracle_java_launcher.py")}[language]

    def executable(name):
        path = shutil.which(name)
        if not path:
            raise ExecError("oracle interpreter unavailable", [name])
        return str(Path(path).resolve(strict=True))

    if interpreter is not None:
        # A supervisor-verified pinned runtime (TypeScript pilot); never a PATH lookup.
        if language != "typescript" or not Path(interpreter).is_absolute():
            raise ExecError("pinned interpreter supplied to another oracle")
        interpreter = str(Path(interpreter).resolve(strict=True))
    else:
        interpreter = executable(tool)
    worker = sandbox.load_trusted(filename, (WORKER.parent / filename).read_bytes())
    flags = []
    prefix = []
    if language == "typescript":
        # Node 22.18+ has type stripping enabled by default. Earlier 22.x
        # releases need an explicit opt-in; older versions fail closed.
        version = subprocess.run([interpreter, "--version"], capture_output=True, timeout=10)
        match = re.fullmatch(rb"v(\d+)\.(\d+)\.\d+\s*", version.stdout)
        if version.returncode or not match:
            raise ExecError("cannot verify TypeScript runtime version")
        major, minor = map(int, match.groups())
        if major < 22 or (major == 22 and minor < 6):
            raise ExecError("TypeScript oracle requires Node 22.6 or newer")
        # The TypeScript parser uses WebAssembly. V8's trap handler can
        # reserve more virtual address space than the sandbox's 6 GiB cap.
        # Use explicit Wasm bounds checks instead; never relax the OS limit.
        flags = ["--disable-wasm-trap-handler"]
        if (major, minor) < (22, 18) or major == 23 and minor < 6:
            flags.append("--experimental-strip-types")
    if language == "java":
        driver = sandbox.load_trusted("FactoryOracleWorker.java", (WORKER.parent / "FactoryOracleWorker.java").read_bytes())
        flags = ["-I", "-S"]
        dependencies, _ = load_java_dependencies(sandbox, java_pins, java_artifacts)
        from factory_governance.policy import path_is_safe

        if any(not isinstance(path, str) or not path_is_safe(path) or "*" in path or "?" in path
               or not path.startswith("src/main/java/") or not path.endswith(".java") for path in java_sources):
            raise ExecError("invalid authorized Java source")
        manifest = sandbox.load_trusted("java-oracle-sources.json",
                                        json.dumps(sorted(set(java_sources))).encode("utf-8"))
        prefix = [executable("javac"), executable("java"), str(driver), os.pathsep.join(dependencies), str(manifest)]

    deadline = time.monotonic() + budget
    results = []
    for case in tests["cases"]:
        request = json.dumps({"function": case["function"], "args": case.get("args", [])},
                             allow_nan=False)
        if len(request.encode("utf-8")) > MAX_REQUEST:
            results.append(CaseResult(case["id"], case["criterion"], "error", "invalid or incomplete candidate response"))
            continue
        argv = [interpreter, *flags, str(worker), *prefix, str(sandbox.work), tests["module"], request]
        results.append(_evaluate(sandbox, case, argv, call_timeout, deadline,
                                 _js_response if language in ("javascript", "typescript") else None))
    return results


def _read_frames(stream, events: queue.Queue) -> None:
    """Split candidate-shared stdout into protocol frames; discard other lines."""
    buffer, total, skipping = b"", 0, False
    try:
        while True:
            chunk = stream.read1(65536)
            if not chunk:
                events.put(("eof", None))
                return
            total += len(chunk)
            if total > MAX_STREAM:
                events.put(("overflow", None))
                return
            buffer += chunk
            while True:
                end = buffer.find(b"\n")
                if end < 0:
                    if len(buffer) > MAX_LINE:
                        if not skipping and buffer.startswith(FRAME):
                            events.put(("overflow", None))
                            return
                        buffer, skipping = b"", True
                    break
                line, buffer = buffer[:end], buffer[end + 1:]
                if line.endswith(b"\r"):
                    line = line[:-1]  # text-mode writers on Windows
                if skipping:
                    skipping = False
                elif line == INVOKING:
                    events.put(("invoking", None))
                elif line.startswith(RESULT):
                    events.put(("result", line[len(RESULT):]))
                elif line.startswith(FRAME):
                    events.put(("invalid", None))
    except (OSError, ValueError):
        events.put(("eof", None))


def _candidate_response(sandbox: Any, argv: list[str], timeout: float) -> Any:
    """Return the single result frame, {"outcome": "timeout"} or None.

    A timeout is reported only after the worker announced that it invoked the
    target; before that point every failure is an infrastructure error. The
    process exit status is not evidence: workers exit explicitly after their
    result, and candidate code may change the status.
    """
    proc = sandbox.popen(argv)
    events: queue.Queue = queue.Queue()
    deadline = time.monotonic() + timeout
    threading.Thread(target=_read_frames, args=(proc.stdout, events), daemon=True).start()
    invoked, result = False, None
    try:
        while result is None:
            try:
                kind, data = events.get(timeout=max(0, deadline - time.monotonic()))
            except queue.Empty:
                return {"outcome": "timeout"} if invoked else None
            if kind == "invoking" and not invoked:
                invoked = True
            elif kind == "result":
                result = data
            else:
                return None
        try:
            kind, _ = events.get(timeout=EXIT_GRACE)
        except queue.Empty:
            kind = "eof"  # still running after its result; stopped below
        if kind != "eof":
            return None   # a second frame or excess output after the result
        return json.loads(result)
    finally:
        if proc.poll() is None:
            sandbox.stop_process(proc)
        proc.stdout.close()


def classify(results: list[CaseResult], phase: str, missing_is_red: bool) -> tuple[str, str]:
    """phase red: every case fails or (new module/function) is missing; green: every case passes."""
    if not results:
        return "ERROR", "executor returned no acceptance results"
    if any(r.status == "error" for r in results):
        return "ERROR", "infrastructure error: " + "; ".join(f"{r.id} {r.detail}" for r in results
                                                             if r.status == "error")[:300]
    if phase != "green" and any(r.detail == TIMEOUT_DETAIL for r in results):
        # A timeout may come from the host, not from the base. Never call it RED.
        return "ERROR", "timeout during red verification is inconclusive"
    if phase == "green":
        bad = [r.id for r in results if r.status != "pass"]
        return ("PASS", "all acceptance cases pass") if not bad else ("FAIL", f"failing cases: {bad}")
    passing = [r.id for r in results if r.status == "pass"]
    if passing:
        return "INVALID_RED", f"cases already pass on the base: {passing}"
    if not missing_is_red and any(r.status == "missing" for r in results):
        return "ERROR", "symbol missing where it must already exist"
    return "RED", "every acceptance case fails on the base"
