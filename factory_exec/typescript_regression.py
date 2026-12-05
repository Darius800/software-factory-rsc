"""Isolated TypeScript/Vitest regression and strict type check (trust model T1).

The supervisor prepares, outside the sandbox, a regression tree (base, Tester
tests and candidate) plus the Core-pinned Vitest runtime, and installs both in
the sandbox's read-only trusted area. The Core harness
(``isolated_vitest_harness.mjs``) runs Vitest there on the declared test files
only, with a Core configuration that ignores every project configuration file.
Developer-changed modules never run in the harness process: they are proxied,
and each call runs in a fresh child process that returns data only. The
verdict is the harness frame carrying a nonce sent on stdin; the executed test
count must reach a static count of the declared tests. Skips, collection
errors, ``.only`` or a missing frame are inconclusive, never a pass.

The type check runs the Core-pinned ``tsc`` with a Core configuration
(strict, erasable syntax only, no DOM or Node ambient types) on the changed
source files; it never executes candidate code. Its errors make the
regression FAIL.
"""

import json
import os
import re
import secrets
import shutil
import tempfile
from pathlib import Path

from factory_exec import ExecError

HERE = Path(__file__).resolve().parent
HARNESS = HERE / "isolated_vitest_harness.mjs"
EXPORTS_WORKER = HERE / "isolated_vitest_exports.mjs"
GUARD = HERE / "isolated_vitest_guard.mjs"
ORACLE_WORKER = HERE / "oracle_worker.mjs"
FRAME = b"\x1eFACTORY-VITEST/1 "
SOURCE_SUFFIXES = (".ts", ".mts", ".cts")
TEST_SUFFIXES = (".test.ts", ".test.mts", ".test.cts")
MAX_INCLUDE = 16
MAX_TEST_FILES = 200
CALL_TIMEOUT_MS = 20000
HARNESS_TIMEOUT = 600
TYPECHECK_TIMEOUT = 300
_PATTERN = re.compile(r"(?:[A-Za-z0-9_*][A-Za-z0-9_.*-]{0,63}/){0,8}[A-Za-z0-9_*][A-Za-z0-9_.*-]{0,63}")
# Calls that declare a test; .skip/.todo/.only/.each are never counted, so the
# executed count can only exceed this lower bound for legitimate suites.
_DECLARED = re.compile(rb"(?<![\w$.])(?:it|test)(?:\.(?:concurrent|sequential|fails))?\s*\(")
TSCONFIG = {
    "strict": True, "noEmit": True, "target": "es2023", "lib": ["es2023"], "module": "esnext",
    "moduleResolution": "bundler", "allowImportingTsExtensions": True, "erasableSyntaxOnly": True,
    "verbatimModuleSyntax": True, "isolatedModules": True, "skipLibCheck": True, "types": [],
    "noFallthroughCasesInSwitch": True, "forceConsistentCasingInFileNames": True,
}
HARNESS_ERRORS = ("config", "exports", "unsupported export", "vitest")
CONFIG_NAMES = re.compile(r"(?:vitest|vite)\.(?:config|workspace|projects)\.[A-Za-z]+|vitest\.setup\.[A-Za-z]+")


def validate_include(patterns) -> tuple[str, ...]:
    """Declared regression scope: explicit relative test patterns, never the whole repository."""
    if (not isinstance(patterns, list) or not 1 <= len(patterns) <= MAX_INCLUDE
            or len(set(map(str, patterns))) != len(patterns)):
        raise ExecError("invalid TypeScript regression scope")
    for pattern in patterns:
        if (not isinstance(pattern, str) or not _PATTERN.fullmatch(pattern) or not pattern.endswith(TEST_SUFFIXES)
                or any(part in ("", ".", "..", "node_modules") or part.startswith(".") for part in pattern.split("/"))
                or "***" in pattern or pattern.split("/")[0] in ("**", "*")):
            raise ExecError("invalid TypeScript regression pattern")
    return tuple(patterns)


def regression_tests(tree: dict[str, bytes], patterns) -> list[str]:
    from factory_governance.policy import path_matches
    tests = sorted(path for path in tree if path.endswith(TEST_SUFFIXES)
                   and any(path_matches(pattern, path) for pattern in patterns))
    if not 1 <= len(tests) <= MAX_TEST_FILES:
        raise ExecError("TypeScript regression scope matches no or too many test files")
    return tests


def declared_tests(tree: dict[str, bytes], tests) -> int:
    return sum(len(_DECLARED.findall(tree[path])) for path in tests)


def vitest_status(payload, nonce: str, declared: int) -> str:
    """PASS, FAIL or ERROR from the harness frame; anything unexpected is ERROR."""
    if (not isinstance(payload, dict) or payload.get("nonce") != nonce or payload.get("isolated") is not True
            or "error" in payload or set(payload) != {"nonce", "isolated", "counts"}):
        return "ERROR"
    counts = payload["counts"]
    keys = {"tests", "passed", "failed", "skipped", "errors"}
    if (not isinstance(counts, dict) or set(counts) != keys
            or any(type(counts[key]) is not int or counts[key] < 0 for key in keys)
            or counts["passed"] + counts["failed"] + counts["skipped"] != counts["tests"]):
        return "ERROR"
    if counts["tests"] < max(1, declared) or counts["errors"] or counts["skipped"]:
        return "ERROR"
    return "FAIL" if counts["failed"] else "PASS"


def _frame(stdout: bytes):
    frames = [line[len(FRAME):] for line in stdout.replace(b"\r", b"").split(b"\n") if line.startswith(FRAME)]
    if len(frames) != 1:
        return None
    try:
        return json.loads(frames[0])
    except ValueError:
        return None


def _materialize(tree: dict[str, bytes], root: Path) -> None:
    from factory_governance.policy import path_is_safe
    for rel, data in tree.items():
        if not path_is_safe(rel):
            raise ExecError("unsafe regression path")
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def typecheck(box, node: str, tree: dict[str, bytes], sources, typescript_modules: Path) -> str:
    """PASS or FAIL from the Core-pinned compiler; ERROR if it cannot decide."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "tc"
        _materialize(tree, root)
        if (root / "node_modules").exists():
            raise ExecError("candidate may not supply compiler files")
        shutil.copytree(typescript_modules, root / "node_modules", symlinks=True)
        trusted = box.load_trusted_tree("typecheck", root)
    config = {"compilerOptions": TSCONFIG, "files": [str(trusted / path) for path in sources]}
    project = box.load_trusted("factory-tsconfig.json", json.dumps(config).encode())
    compiler = str(trusted / "node_modules" / "typescript" / "bin" / "tsc")
    result = box.run([node, "--max-old-space-size=1024", compiler, "-p", str(project)], timeout=TYPECHECK_TIMEOUT)
    return "PASS" if result.returncode == 0 else "FAIL" if result.returncode in (1, 2) else "ERROR"


def isolated_regression(box_factory, node: str, tree: dict[str, bytes], candidate_paths, patterns,
                        vitest_modules: Path, typescript_modules: Path) -> dict:
    """Return a bounded regression receipt; raw framework output never enters the ledger."""
    stage = "scope"
    observed = {}
    try:
        patterns = validate_include(list(patterns))
        tests = regression_tests(tree, patterns)
        declared = declared_tests(tree, tests)
        changed = sorted(set(candidate_paths))
        if any(path not in tree for path in changed):
            raise ExecError("deleted candidate sources cannot be isolated")
        sources = [path for path in changed if path.endswith(SOURCE_SUFFIXES) and not path.endswith(TEST_SUFFIXES)]
        if not sources or len(sources) != len(changed) or set(sources) & set(tests):
            raise ExecError("candidate change outside isolated TypeScript sources")
        stage = "typecheck"
        box = box_factory()
        try:
            checked = typecheck(box, node, tree, sources, typescript_modules)
        finally:
            box.destroy()
        if checked == "ERROR":
            raise ExecError("type check inconclusive")
        stage = "harness"
        box = box_factory()
        try:
            with tempfile.TemporaryDirectory() as directory:
                root = Path(directory) / "rt"
                _materialize(tree, root)
                if (root / "node_modules").exists():
                    raise ExecError("candidate may not supply framework runtime files")
                shutil.copytree(vitest_modules, root / "node_modules", symlinks=True)
                trusted = box.load_trusted_tree("regression", root)
            harness = box.load_trusted(HARNESS.name, HARNESS.read_bytes())
            box.load_trusted(GUARD.name, GUARD.read_bytes())
            oracle = box.load_trusted(ORACLE_WORKER.name, ORACLE_WORKER.read_bytes())
            exports = box.load_trusted(EXPORTS_WORKER.name, EXPORTS_WORKER.read_bytes())
            config = {"tests": tests, "changed": sources, "flags": ["--disable-wasm-trap-handler"],
                      "call_timeout_ms": CALL_TIMEOUT_MS}
            nonce = secrets.token_hex(32)
            execution = box.run([node, "--disable-wasm-trap-handler", "--max-old-space-size=1024", str(harness),
                                 str(oracle), str(exports), str(trusted), json.dumps(config)],
                                timeout=HARNESS_TIMEOUT, stdin=(nonce + "\n").encode("ascii"))
        finally:
            box.destroy()
        stage = "verdict"
        payload = _frame(execution.stdout)
        # Core-observed facts only: the exit status and the harness's own stage label.
        observed = {"exit_code": execution.returncode,
                    **({"harness_error": payload["error"]} if isinstance(payload, dict)
                       and payload.get("error") in HARNESS_ERRORS else {})}
        if os.environ.get("FACTORY_TS_DIAGNOSTICS") == "1":  # test diagnostics, never set by the engine
            observed["stderr_tail"] = execution.stderr[-2000:].decode("utf-8", "replace")
        status = vitest_status(payload, nonce, declared)
        if status == "ERROR":
            raise ExecError("isolated Vitest regression inconclusive")
        final = "FAIL" if "FAIL" in (status, checked) else "PASS"
        return {"status": final, "counts": payload["counts"], "declared_tests": declared,
                "typecheck": checked, "isolated": True, "framework": "vitest",
                "independent_acceptance": False, "network": False}
    except (ExecError, OSError, UnicodeError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        return {"status": "ERROR", "reason": "isolated TypeScript regression inconclusive",
                "failure_stage": stage, **observed, "independent_acceptance": False, "network": False}
