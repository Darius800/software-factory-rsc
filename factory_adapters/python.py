"""Python adapter: unittest, pytest, Ruff, syntax check, packaging and dependency files."""

import re
from pathlib import Path

from factory_adapters.base import Command, Project, safe_rel

LOCKS = ("uv.lock", "poetry.lock", "Pipfile.lock", "requirements.txt")
MARKERS = {"pyproject.toml", "setup.py", "setup.cfg", "requirements.txt"}


def _text(path: Path, limit: int = 262144) -> str:
    try:
        return path.read_bytes()[:limit].decode("utf-8", "replace")
    except OSError:
        return ""


def detect(rel: str, files: set[str], path: Path) -> Project | None:
    if not files & MARKERS:
        return None
    blob = " ".join(_text(path / f) for f in ("pyproject.toml", "requirements.txt", "requirements-dev.txt",
                                               "setup.cfg") if f in files)
    pytest = bool(files & {"pytest.ini", "conftest.py"}) or re.search(r"(?m)^\s*pytest\b|[\"']pytest", blob) is not None \
        or "[tool.pytest" in blob
    features = []
    if files & {"ruff.toml", ".ruff.toml"} or "[tool.ruff" in blob:
        features.append("ruff")
    if "pyproject.toml" in files and "[build-system]" in blob:
        features.append("packaging")
    lock = next((f for f in LOCKS if f in files), None)
    return Project("python", rel, "pip", "pytest" if pytest else "unittest", lock, tuple(features))


def commands(p: Project, tests: list[str] | None, report: str) -> list[Command]:
    tests = [safe_rel(t) for t in (tests or [])]
    out = []
    if p.lockfile == "requirements.txt":
        out.append(Command("prepare", ("python", "-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                                       "-r", "requirements.txt"), p.root, 900, network=True))
    out.append(Command("syntax", ("python", "-m", "compileall", "-q", "-x", r"(^|[/\\])(\.venv|venv|node_modules)[/\\]",
                                  "."), p.root, 300))
    if p.framework == "pytest":
        out.append(Command("test", ("python", "-m", "pytest", "-q", "-p", "no:cacheprovider", "--junitxml", report,
                                    *tests), p.root, 1800, report=report, report_format="junit"))
    else:
        out.append(Command("test", ("python", "@core:unittest_junit.py", report, *tests), p.root, 1800,
                           report=report, report_format="junit"))
    if "ruff" in p.features:
        out.append(Command("lint", ("ruff", "check", "--output-format", "json", "."), p.root, 300))
    if "packaging" in p.features:
        out.append(Command("build", ("python", "-m", "pip", "wheel", "--disable-pip-version-check", "--no-deps",
                                     "-w", ".factory-build", "."), p.root, 900, network=True))
    return out
