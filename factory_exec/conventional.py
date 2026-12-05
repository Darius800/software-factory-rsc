"""Conventional project execution for the FAST and STANDARD profiles.

Runs a project's own toolchain on the candidate tree (dependency install, test
suite, type check, lint, build) through the existing factory_adapters plans,
inside the OS sandbox: a disposable workspace owned by an unprivileged user,
no inherited environment or credentials, hidden runner home and temp, and
network only for the dependency install step. Project scripts (for example
``npm run build``) do run: this is conventional execution, not the isolated
STRICT verifier, and its framework report is candidate-influenced evidence.
The result is a bounded receipt: purpose, exit code and duration per step, and
test counts. Raw output never enters the ledger.
"""

import shutil
import tempfile
from pathlib import Path

from factory_exec import ExecError

PURPOSES = ("syntax", "test", "typecheck", "lint", "build")
ECOSYSTEM = {"python": "python", "javascript": "node", "typescript": "node", "java": "java", "php": "php"}
TOOLS = ("node", "npm", "npx", "pnpm", "python", "mvn", "gradle", "java", "javac", "php", "composer")


def validate_contract(contract, language: str) -> dict:
    """Registry contract: {"root": "<dir>", "purposes": [...]}; the Core plans every command."""
    from factory_governance.policy import path_is_safe
    if (not isinstance(contract, dict) or set(contract) != {"root", "purposes"}
            or not isinstance(contract["root"], str) or language not in ECOSYSTEM
            or (contract["root"] != "." and (not path_is_safe(contract["root"]) or any(c in contract["root"] for c in "*?")
                                             or any(p.startswith(".") or p == "node_modules"
                                                    for p in contract["root"].split("/"))))
            or not isinstance(contract["purposes"], list) or "test" not in contract["purposes"]
            or len(set(contract["purposes"])) != len(contract["purposes"])
            or any(p not in PURPOSES for p in contract["purposes"])):
        raise ExecError("invalid conventional execution contract")
    return {"root": contract["root"], "purposes": list(contract["purposes"])}


def default_tools(node_bin: str | None = None) -> dict[str, str]:
    """Absolute tool paths handed to the sandbox; nothing from the candidate tree.

    Node, npm and npx come from the pinned distribution when given."""
    found = {}
    if node_bin is not None:
        for name in ("node", "npm", "npx"):
            path = Path(node_bin) / name
            if path.exists():
                found[name] = str(path)
    for name in TOOLS:
        if name in found:
            continue
        path = "/usr/bin/python3" if name == "python" else shutil.which(name)
        if path and Path(path).exists():
            found[name] = str(Path(path).resolve(strict=True))
    return found


def _materialize(tree: dict[str, bytes], root: Path) -> None:
    from factory_governance.policy import path_is_safe
    for rel, data in tree.items():
        if not path_is_safe(rel):
            raise ExecError("unsafe tree path")
        target = root / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(data)


def summarize(results: dict) -> dict:
    """PASS, FAIL or ERROR from the step outcomes and the test report."""
    steps = [{"purpose": o.command.purpose, "exit_code": o.exit_code, "seconds": int(o.duration_s)}
             for o in results["steps"]]
    tests = results.get("tests")
    receipt = {"steps": steps, "independent_acceptance": False}
    if results.get("prepare_failed") or tests is None or any(s["exit_code"] is None for s in steps):
        return {"status": "ERROR", "reason": "conventional execution inconclusive", **receipt}
    if tests.status not in ("PASS", "FAIL"):
        return {"status": "ERROR", "reason": "test report inconclusive", **receipt}
    counts = dict(tests.counts)
    if tests.status == "PASS" and counts.get("skip"):
        return {"status": "ERROR", "reason": "skipped tests", "counts": counts, **receipt}
    failed = tests.status == "FAIL" or any(s["exit_code"] != 0 for s in steps if s["purpose"] != "test")
    return {"status": "FAIL" if failed else "PASS", "counts": counts, **receipt}


def conventional_regression(tree: dict[str, bytes], contract: dict, language: str, *, box_factory=None,
                            tools: dict[str, str] | None = None) -> dict:
    from factory_adapters import AdapterError
    from factory_adapters.base import detect_projects
    from factory_adapters.run import run
    from factory_exec.sandbox import Sandbox, SandboxExecutor
    stage = "contract"
    try:
        contract = validate_contract(contract, language)
        node_bin = None
        if box_factory is None and ECOSYSTEM[language] == "node":
            from factory_exec import node_toolchain
            node_toolchain.ensure()
            node_bin = str(node_toolchain.bin_dir())
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _materialize(tree, root)
            stage = "detect"
            projects = [p for p in detect_projects(root) if p.root == contract["root"]
                        and p.ecosystem == ECOSYSTEM[language]]
            if len(projects) != 1:
                raise ExecError("declared project root not detected for the registered language")
            project = projects[0]
            stage = "sandbox"
            box = box_factory() if box_factory is not None else Sandbox(path_prefix=node_bin)
            try:
                box.load_workspace(root)
                executor = SandboxExecutor(box, default_tools(node_bin) if tools is None else tools)
                stage = "execution"
                results = run(project, box.work, executor, purposes=("prepare", *contract["purposes"]))
            finally:
                box.destroy()
        receipt = summarize(results)
        return {**receipt, "profile_executor": "conventional", "project": {
            "root": project.root, "ecosystem": project.ecosystem, "tool": project.tool,
            "framework": project.framework}, "network": "prepare-only"}
    except (AdapterError, ExecError, OSError, UnicodeError, ValueError, TypeError, KeyError) as exc:
        return {"status": "ERROR", "reason": "conventional execution inconclusive", "failure_stage": stage,
                "detail": type(exc).__name__, "independent_acceptance": False}
