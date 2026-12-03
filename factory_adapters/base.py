"""Common adapter interface, project detection and result normalization."""

import json
import os
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from factory_adapters import AdapterError
from factory_governance.policy import path_is_safe

SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target",
             ".gradle", ".idea", ".factory"}
MAX_REPORT_BYTES = 20 * 1024 * 1024
TEST_STATUSES = ("pass", "fail", "error", "skip")
_ASSERTION_TYPE = re.compile(r"Assert|Expectation|ComparisonFailure", re.I)


@dataclass(frozen=True)
class Project:
    ecosystem: str          # python | node | java | php
    root: str               # repository-relative POSIX path, "." for the repository root
    tool: str               # unittest|pytest / npm|pnpm / maven|gradle / composer
    framework: str          # unittest|pytest / vitest|jest / junit / phpunit
    lockfile: str | None
    features: tuple[str, ...] = ()


@dataclass(frozen=True)
class Command:
    """A fixed command template instance. argv[0] is a tool name resolved by the executor."""
    purpose: str            # prepare | test | lint | typecheck | build | syntax
    argv: tuple[str, ...]
    cwd: str                # repository-relative
    timeout: int
    network: bool = False
    report: str | None = None      # relative path of the machine-readable report, if any
    report_format: str | None = None


@dataclass
class TestCase:
    name: str
    status: str
    message: str = ""


@dataclass
class TestReport:
    status: str             # PASS | FAIL | ERROR | NO_TESTS
    exit_code: int | None
    cases: list[TestCase] = field(default_factory=list)
    reason: str = ""

    @property
    def counts(self) -> dict[str, int]:
        return {s: sum(c.status == s for c in self.cases) for s in TEST_STATUSES}


def _walk_dirs(root: Path, max_depth: int = 4):
    root = Path(root)
    for dirpath, dirnames, filenames in os.walk(root):
        rel = Path(dirpath).relative_to(root)
        depth = 0 if str(rel) == "." else len(rel.parts)
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS and not d.startswith("."))
        if depth >= max_depth:
            dirnames[:] = []
        yield rel.as_posix(), set(filenames), Path(dirpath)


def detect_projects(root: Path) -> list[Project]:
    """Every project in a repository (monorepos and mixed languages included)."""
    from factory_adapters import java, node, php, python
    found: list[Project] = []
    for rel, files, path in _walk_dirs(root):
        if Path(path).is_symlink():
            continue
        for mod in (python, node, java, php):
            p = mod.detect(rel, files, path)
            if p:
                found.append(p)
    return sorted(found, key=lambda p: (p.root, p.ecosystem))


def owning_project(projects: list[Project], path: str) -> Project | None:
    """The deepest project whose root contains path."""
    best = None
    for p in projects:
        if p.root == "." or path == p.root or path.startswith(p.root + "/"):
            if best is None or len(p.root) > len(best.root):
                best = p
    return best


def safe_rel(path: str) -> str:
    if not path_is_safe(path) or any(c in path for c in "*?"):
        raise AdapterError("unsafe path", [repr(path)])
    return path


# ---- report parsing ------------------------------------------------------------

def _read_report(path: Path) -> bytes:
    if path.is_symlink() or not path.is_file():
        raise AdapterError("report missing or not a regular file", [str(path)])
    data = path.read_bytes()
    if len(data) > MAX_REPORT_BYTES:
        raise AdapterError("report too large", [str(path)])
    if b"<!DOCTYPE" in data or b"<!ENTITY" in data:
        raise AdapterError("report contains a DTD; refused", [str(path)])
    return data


def parse_junit(paths: list[Path]) -> list[TestCase]:
    cases: list[TestCase] = []
    for path in paths:
        root = ET.fromstring(_read_report(path))
        for tc in root.iter("testcase"):
            name = f"{tc.get('classname', '')}::{tc.get('name', '')}".strip(":")
            if tc.find("error") is not None:
                el = tc.find("error")
                cases.append(TestCase(name, "error", (el.get("message") or el.text or "")[:300]))
            elif tc.find("failure") is not None:
                el = tc.find("failure")
                ftype = el.get("type") or ""
                # Vitest reports a suite that cannot load (missing module, syntax error) as a
                # failure on a synthetic case named after the file; a non-assertion failure
                # type is likewise an error, not a failed expectation.
                infra = tc.get("name") == tc.get("classname") or (ftype and not _ASSERTION_TYPE.search(ftype))
                cases.append(TestCase(name, "error" if infra else "fail", (el.get("message") or el.text or "")[:300]))
            elif tc.find("skipped") is not None:
                cases.append(TestCase(name, "skip"))
            else:
                cases.append(TestCase(name, "pass"))
        # Suite-level errors (collection/import failures) are infrastructure errors.
        for ts in root.iter("testsuite"):
            if int(ts.get("errors", "0") or 0) > sum(1 for c in ts.iter("testcase") if c.find("error") is not None):
                cases.append(TestCase(f"{ts.get('name', 'suite')}::<collection>", "error", "suite-level error"))
    return cases


def parse_jest_json(path: Path) -> list[TestCase]:
    data = json.loads(_read_report(path))
    cases = []
    for suite in data.get("testResults", []):
        if suite.get("status") == "failed" and not suite.get("assertionResults"):
            cases.append(TestCase(suite.get("name", "suite"), "error", (suite.get("message") or "")[:300]))
        for a in suite.get("assertionResults", []):
            status = {"passed": "pass", "failed": "fail", "pending": "skip", "skipped": "skip",
                      "todo": "skip"}.get(a.get("status"), "error")
            suite_name = str(suite.get("name", "")).replace("\\", "/")
            case_name = a.get("fullName", a.get("title", ""))
            # Jest fullName is only unique within one file. Preserve the suite
            # identity so monorepos with duplicate assertion names normalize safely.
            name = f"{suite_name}::{case_name}" if suite_name else case_name
            cases.append(TestCase(name, status,
                                  " ".join(a.get("failureMessages", []))[:300]))
    return cases


def normalize(exit_code: int | None, cases: list[TestCase], reason: str = "") -> TestReport:
    if exit_code is None:
        return TestReport("ERROR", None, cases, reason or "did not complete")
    if not cases:
        return TestReport("NO_TESTS" if exit_code in (0, 5) else "ERROR", exit_code, cases,
                          reason or "no test cases reported")
    c = {s: sum(x.status == s for x in cases) for s in TEST_STATUSES}
    if c["error"]:
        return TestReport("ERROR", exit_code, cases, "test errors (collection, import or setup)")
    if c["fail"]:
        if exit_code == 0:
            return TestReport("ERROR", exit_code, cases, "failures reported with exit code 0")
        return TestReport("FAIL", exit_code, cases)
    if exit_code != 0:
        return TestReport("ERROR", exit_code, cases, "non-zero exit code without test failures")
    return TestReport("PASS", exit_code, cases)


# ---- RED / GREEN classification -------------------------------------------------

def classify_red(report: TestReport, required: list[str]) -> tuple[bool, str]:
    """RED is valid only if every required test ran and failed an assertion (no errors)."""
    if report.status == "ERROR":
        return False, f"infrastructure error, not RED: {report.reason}"
    by_name = {c.name: c for c in report.cases}
    missing = [n for n in required if not any(_same(n, k) for k in by_name)]
    if missing:
        return False, f"required tests did not run: {missing[:5]}"
    bad = [n for n in required for k, c in by_name.items() if _same(n, k) and c.status != "fail"]
    if bad:
        return False, f"tests not failing on base (passed or skipped): {bad[:5]}"
    return True, "every required test fails an assertion on the base"


def classify_green(report: TestReport, required: list[str]) -> tuple[bool, str]:
    if report.status != "PASS":
        return False, f"{report.status}: {report.reason}"
    by_name = {c.name: c for c in report.cases}
    missing = [n for n in required if not any(_same(n, k) for k in by_name)]
    if missing:
        return False, f"required tests did not run: {missing[:5]}"
    skipped = [k for k, c in by_name.items() if c.status == "skip" and any(_same(n, k) for n in required)]
    if skipped:
        return False, f"required tests skipped: {skipped[:5]}"
    return True, "every test passes"


def _same(required: str, reported: str) -> bool:
    return reported == required or reported.endswith("::" + required) or reported.endswith("." + required) \
        or reported.endswith(" " + required)


def read_json_file(path: Path) -> Any:
    return json.loads(_read_report(path))


_PKG_NAME = re.compile(r"^[A-Za-z0-9@/._-]{1,200}$")
