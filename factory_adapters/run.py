"""Run adapter commands through an executor and normalize the results.

The executor decides isolation (factory_exec.sandbox on Linux CI). The
LocalExecutor here has no isolation and is only for trusted fixtures and tests.
"""

import os
import shutil
import subprocess
import sys
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Protocol

from factory_adapters import AdapterError, java, node, php, python
from factory_adapters.base import (
    Command, Project, TestReport, normalize, parse_jest_json, parse_junit,
)

CORE_ROOT = Path(__file__).resolve().parents[1]
REPORT = ".factory-reports/tests.xml"
MODULES = {"python": python, "node": node, "java": java, "php": php}


@dataclass
class Outcome:
    command: Command
    exit_code: int | None
    duration_s: float
    reason: str = ""
    stdout_tail: str = ""


class Executor(Protocol):
    def execute(self, cmd: Command, workdir: Path) -> Outcome: ...


class LocalExecutor:
    """No isolation. Trusted fixtures only. Network flag is not enforced here."""

    def execute(self, cmd: Command, workdir: Path) -> Outcome:
        exe = shutil.which(cmd.argv[0]) if cmd.argv[0] not in ("python",) else sys.executable
        cmd = Command(cmd.purpose, tuple(core_file(a) for a in cmd.argv), cmd.cwd, cmd.timeout, cmd.network,
                      cmd.report, cmd.report_format)
        if exe is None:
            return Outcome(cmd, None, 0.0, f"tool not installed: {cmd.argv[0]}")
        if cmd.report:
            target = workdir / cmd.cwd / cmd.report
            (target if cmd.report_format == "junit-dir" else target.parent).mkdir(parents=True, exist_ok=True)
        env = {k: v for k, v in os.environ.items() if k in ("PATH", "HOME", "USERPROFILE", "SYSTEMROOT", "TEMP",
                                                          "TMP", "JAVA_HOME", "LANG", "APPDATA", "LOCALAPPDATA")}
        env["PYTHONPATH"] = str(CORE_ROOT)
        env["PYTHONDONTWRITEBYTECODE"] = "1"
        start = time.monotonic()
        try:
            proc = subprocess.run([exe, *cmd.argv[1:]], cwd=workdir / cmd.cwd, env=env, capture_output=True,
                                  timeout=cmd.timeout)
        except subprocess.TimeoutExpired:
            return Outcome(cmd, None, time.monotonic() - start, f"timeout after {cmd.timeout}s")
        tail = (proc.stdout + proc.stderr).decode("utf-8", "replace")[-2000:]
        return Outcome(cmd, proc.returncode, time.monotonic() - start, "", tail)


CORE_FILES = ("unittest_junit.py", "gradle-resolve.init.gradle")


def core_file(arg: str) -> str:
    """Resolve an @core: marker to a trusted Core file (never a file of the candidate tree)."""
    if not arg.startswith("@core:"):
        return arg
    name = arg[len("@core:"):]
    if name not in CORE_FILES:
        raise AdapterError("unknown Core helper", [name])
    return str(Path(__file__).resolve().parent / name)


def plan(project: Project, workdir: Path, tests: list[str] | None = None) -> list[Command]:
    mod = MODULES[project.ecosystem]
    if project.ecosystem == "php":
        return mod.commands(project, tests, REPORT, php.php_files(workdir / project.root))
    return mod.commands(project, tests, REPORT)


def collect_report(project: Project, cmd: Command, workdir: Path, outcome: Outcome) -> TestReport:
    if outcome.exit_code is None:
        return TestReport("ERROR", None, [], outcome.reason)
    base = workdir / project.root
    try:
        if cmd.report_format == "junit":
            path = base / cmd.report
            cases = parse_junit([path]) if path.exists() else []
        elif cmd.report_format == "junit-dir":
            d = base / cmd.report
            cases = parse_junit(sorted(d.glob("*.xml"))) if d.is_dir() and not d.is_symlink() else []
        elif cmd.report_format == "jest-json":
            path = base / cmd.report
            cases = parse_jest_json(path) if path.exists() else []
        else:
            raise AdapterError("command has no test report", [cmd.purpose])
    except (AdapterError, OSError, ValueError) as exc:
        return TestReport("ERROR", outcome.exit_code, [], f"report unreadable: {exc}")
    return normalize(outcome.exit_code, cases)


def run(project: Project, workdir: Path, executor: Executor, tests: list[str] | None = None,
        purposes: tuple[str, ...] = ("prepare", "syntax", "test", "typecheck", "lint", "build")) -> dict:
    """Run the planned commands in order; prepare failure stops the run."""
    results: dict = {"project": project, "steps": [], "tests": None}
    for cmd in plan(project, workdir, tests):
        if cmd.purpose not in purposes:
            continue
        outcome = executor.execute(cmd, workdir)
        results["steps"].append(outcome)
        if cmd.purpose == "test":
            results["tests"] = collect_report(project, cmd, workdir, outcome)
        if cmd.purpose == "prepare" and outcome.exit_code != 0:
            results["prepare_failed"] = outcome.reason or f"exit {outcome.exit_code}"
            if "test" in purposes:
                results["tests"] = TestReport("ERROR", outcome.exit_code, [], results["prepare_failed"])
            break
    return results
