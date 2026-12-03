"""Offline framework regression bridge.

The trusted supervisor supplies an approved project descriptor and a sandbox
already loaded with the validated candidate and separately prepared dependencies.
No dependency acquisition, candidate-selected commands, or network is allowed.
Framework reports are candidate-controlled diagnostics, never independent
acceptance evidence. This module does not register or authorize a project.
"""

import os
import stat
import tempfile
import xml.etree.ElementTree as ET
from contextlib import contextmanager
from pathlib import Path

from factory_adapters import AdapterError
from factory_adapters.base import Command, MAX_REPORT_BYTES, Project, normalize, parse_jest_json, parse_junit, safe_rel
from factory_adapters.run import MODULES, REPORT, core_file
from factory_exec import ExecError
from factory_exec.dependencies import verify_wheels
from factory_exec.framework_binaries import JUNIT_NAME, PHPUNIT_NAME, verify_junit, verify_phpunit
from factory_exec.java_dependencies import load_java_dependencies
from factory_exec.node_runtime import ENTRY, runtime_contract
from factory_exec.native_packages import NODE_FRAMEWORK

SUPPORTED = {
    ("python", "pip", "unittest"), ("python", "pip", "pytest"),
    ("node", "npm", "vitest"), ("node", "npm", "jest"),
    ("node", "pnpm", "vitest"), ("node", "pnpm", "jest"),
    ("java", "maven", "junit"), ("java", "gradle", "junit"),
    ("java", "standalone", "junit"),
    ("php", "composer", "phpunit"),
}
MAX_REPORT_FILES = 200
MAX_DIRECTORY_ENTRIES = 2000
MAX_CASES = 20000
MAX_SECONDS = 600


def test_command(project: Project):
    """Only the fixed framework regression command; no prepare/build hooks."""
    if (project.ecosystem, project.tool, project.framework) not in SUPPORTED:
        raise ExecError("unaccredited regression framework")
    if project.root != ".":
        safe_rel(project.root)
    if (project.ecosystem, project.tool, project.framework) == ("java", "standalone", "junit"):
        if project.root != ".":
            raise ExecError("standalone Java requires repository root")
        return Command("test", ("python",), ".", 360, report=".factory-reports/junit",
                       report_format="junit-dir")
    planned = MODULES[project.ecosystem].commands(project, None, REPORT)
    commands = [command for command in planned if command.purpose == "test"]
    if len(commands) != 1:
        raise ExecError("expected exactly one regression command")
    command = commands[0]
    if command.network or command.cwd != project.root or not command.report:
        raise ExecError("unsafe regression command")
    if command.report_format not in ("junit", "junit-dir", "jest-json"):
        raise ExecError("unknown regression report format")
    safe_rel(command.report)
    return command


def _parts(command):
    return ([] if command.cwd == "." else command.cwd.split("/")) + command.report.split("/")


@contextmanager
def _directory(root, parts):
    """Unprivileged fd-relative traversal; reject every symlink component."""
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    fd = os.open(root, flags)
    try:
        for part in parts:
            child = os.open(part, flags, dir_fd=fd)
            os.close(fd)
            fd = child
        yield fd
    finally:
        os.close(fd)


def _exists(root, parts):
    try:
        with _directory(root, parts[:-1]) as fd:
            os.stat(parts[-1], dir_fd=fd, follow_symlinks=False)
            return True
    except FileNotFoundError:
        return False


def _read(fd, name, limit):
    file = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
    with os.fdopen(file, "rb") as stream:
        info = os.fstat(stream.fileno())
        if not stat.S_ISREG(info.st_mode) or info.st_size > limit:
            raise ExecError("unsafe or oversized regression report")
        data = stream.read(limit + 1)
    if len(data) > limit or b"\x00" in data:
        raise ExecError("invalid regression report bytes")
    data.decode("utf-8", "strict")
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise ExecError("DTD or entity declaration in report")
    return data


def read_reports(root, command):
    parts = _parts(command)
    if command.report_format != "junit-dir":
        with _directory(root, parts[:-1]) as fd:
            return [_read(fd, parts[-1], MAX_REPORT_BYTES)]
    reports, remaining = [], MAX_REPORT_BYTES
    with _directory(root, parts) as fd:
        with os.scandir(fd) as entries:
            for index, entry in enumerate(entries, 1):
                if index > MAX_DIRECTORY_ENTRIES:
                    raise ExecError("too many report directory entries")
                if not entry.name.endswith(".xml"):
                    continue
                if len(reports) >= MAX_REPORT_FILES:
                    raise ExecError("too many regression reports")
                data = _read(fd, entry.name, remaining)
                remaining -= len(data)
                reports.append(data)
    return reports


def summarize_reports(exit_code, report_format, reports):
    """Return bounded diagnostics, not candidate-supplied prose or test names."""
    if exit_code not in (0, 1):
        raise ExecError("unexpected regression exit code")
    if not reports or len(reports) > MAX_REPORT_FILES:
        raise ExecError("no usable regression reports")
    with tempfile.TemporaryDirectory() as directory:
        paths = []
        for index, data in enumerate(reports):
            path = Path(directory) / str(index)
            path.write_bytes(data)
            paths.append(path)
        if report_format == "jest-json":
            if len(paths) != 1:
                raise ExecError("expected one Jest report")
            cases = parse_jest_json(paths[0])
        elif report_format in ("junit", "junit-dir"):
            cases = parse_junit(paths)
        else:
            raise ExecError("unknown report format")
    if not cases or len(cases) > MAX_CASES:
        raise ExecError("missing or excessive regression cases")
    names = [case.name for case in cases]
    if any(not name for name in names) or len(set(names)) != len(names):
        raise ExecError("missing or duplicate regression case identifiers")
    report = normalize(exit_code, cases)
    if report.counts["skip"]:
        raise ExecError("regression contains skipped cases")
    if report.status not in ("PASS", "FAIL"):
        raise ExecError("inconclusive regression report")
    return {"status": report.status, "counts": report.counts,
            "independent_acceptance": False, "network": False}


def run_offline_regression(box, project: Project, tools: dict[str, str], *, pytest_wheels=None, node_receipt=None, phpunit_phar=None, junit_jar=None,
                           java_pins=(), java_artifacts=None, separate_node_runtime=False):
    """Run one full framework suite in a prepared disposable sandbox."""
    stage = "command"
    try:
        command = test_command(project)
        if separate_node_runtime and (project.ecosystem, project.tool) != ("node", "pnpm"):
            raise ExecError("separate Node runtime requires pnpm regression")
        if (java_pins or java_artifacts is not None) and (project.ecosystem, project.tool) != ("java", "standalone"):
            raise ExecError("Java dependencies supplied to unsupported regression")
        stage = "stale_report_check"
        parts = _parts(command)
        if _exists(box.work, parts):
            raise ExecError("stale regression report destination")
        stage = "tool_lookup"
        exe = tools.get("node" if project.ecosystem == "node" else command.argv[0])
        if not exe or not Path(exe).is_absolute():
            raise ExecError("trusted regression executable unavailable")
        stage = "tool_resolution"
        path = Path(exe).resolve(strict=True)
        if not path.is_file() or path.is_relative_to(box.root):
            raise ExecError("invalid regression executable")
        stage = "command_arguments"
        args = []
        for arg in command.argv[1:]:
            if arg.startswith("@core:"):
                source = Path(core_file(arg))
                arg = str(box.load_trusted(source.name, source.read_bytes()))
            args.append(arg)
        dependency_hashes = None
        stage = "runtime"
        if project.framework == "pytest":
            dependency_hashes = verify_wheels(pytest_wheels)
            worker_path = Path(__file__).resolve().parent / "pytest_worker.py"
            worker = box.load_trusted(worker_path.name, worker_path.read_bytes())
            wheels = [str(box.load_trusted(name, pytest_wheels[name])) for name in sorted(dependency_hashes)]
            if args[:2] != ["-m", "pytest"]:
                raise ExecError("unexpected pytest command")
            args = ["-I", "-S", str(worker), *wheels, "--", *args[2:]]
        elif project.ecosystem == "node":
            if node_receipt != runtime_contract(project.framework):
                raise ExecError("missing reviewed Node runtime receipt")
            if project.root != "." or args[:2] != ["--no-install", project.framework]:
                raise ExecError("unexpected Node regression command")
            dependency_hashes = node_receipt
            # Direct framework entry point; npx/npm/pnpm and their configs
            # are never executed in the candidate regression.
            args = ["--disable-wasm-trap-handler", "--max-old-space-size=512",
                    (NODE_FRAMEWORK + "/" if separate_node_runtime else "") + ENTRY[project.framework], *args[2:]]
            args += ["--runInBand"] if project.framework == "jest" else ["--maxWorkers=1"]
            if separate_node_runtime and project.framework == "jest":
                args += ["--rootDir", str(box.work), "--roots", "src", "tests"]
            elif separate_node_runtime:
                args += ["--root", str(box.work)]
        elif project.ecosystem == "java" and project.tool == "standalone":
            dependency_hashes = verify_junit(junit_jar)
            dependencies, receipt = load_java_dependencies(box, java_pins, java_artifacts)
            dependency_hashes.update(receipt)
            jar = box.load_trusted(JUNIT_NAME, junit_jar)
            worker_path = Path(__file__).resolve().parent / "java_regression_worker.py"
            worker = box.load_trusted(worker_path.name, worker_path.read_bytes())
            java_tools = []
            for name in ("javac", "java"):
                exe = tools.get(name)
                if not exe or not Path(exe).is_absolute():
                    raise ExecError("trusted Java compiler or runtime unavailable")
                resolved = Path(exe).resolve(strict=True)
                if not resolved.is_file() or resolved.is_relative_to(box.root):
                    raise ExecError("invalid Java tool path")
                java_tools.append(str(resolved))
            args = ["-I", "-S", str(worker), *java_tools, str(jar), command.report, *dependencies]
        elif project.ecosystem == "php":
            dependency_hashes = verify_phpunit(phpunit_phar)
            if project.root != "." or not args or args[0] != "vendor/bin/phpunit":
                raise ExecError("unexpected PHP regression command")
            phar = box.load_trusted(PHPUNIT_NAME, phpunit_phar)
            # Only the approved PHAR and test files are loaded. No Composer
            # auto-loader, candidate XML extensions or automatic discovery
            # outside the conventional tests directory.
            args = [str(phar), "--no-configuration", "--do-not-cache-result",
                    "--fail-on-warning", "--fail-on-risky", "--fail-on-incomplete",
                    "--fail-on-skipped", "--log-junit", command.report, "tests"]
        elif project.ecosystem == "python":
            args.insert(0, "-I")
        stage = "report_directory"
        report = Path(command.report)
        directory = report if command.report_format == "junit-dir" else report.parent
        if box.run_quiet(["/usr/bin/mkdir", "-p", "--", directory.as_posix()],
                         cwd=command.cwd, timeout=30) != 0:
            raise ExecError("cannot prepare regression report directory")
        stage = "execution"
        code = box.run_quiet([str(path), *args], cwd=command.cwd,
                             timeout=min(command.timeout, MAX_SECONDS))
        stage = "report"
        result = summarize_reports(code, command.report_format, read_reports(box.work, command))
        return {**result, "framework": project.framework,
                **({"dependency_hashes": dependency_hashes} if dependency_hashes is not None else {})}
    except (AdapterError, ExecError, OSError, UnicodeError, ValueError, TypeError, KeyError,
            AttributeError, RecursionError, ET.ParseError):
        # Raw framework output and attacker-controlled paths never enter the ledger.
        return {"status": "ERROR", "reason": "offline regression inconclusive",
                "failure_stage": stage, "independent_acceptance": False, "network": False}
