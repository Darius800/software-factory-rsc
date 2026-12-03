"""JavaScript/TypeScript adapter: npm and pnpm, Vitest and Jest, ESLint, TypeScript, build, lockfiles."""

import json
from pathlib import Path

from factory_adapters import AdapterError
from factory_adapters.base import Command, Project, safe_rel

ESLINT_CONFIGS = {"eslint.config.js", "eslint.config.mjs", "eslint.config.cjs", "eslint.config.ts", ".eslintrc",
                  ".eslintrc.js", ".eslintrc.cjs", ".eslintrc.json", ".eslintrc.yml", ".eslintrc.yaml"}


def _package(path: Path) -> dict:
    try:
        data = json.loads((path / "package.json").read_bytes()[:1048576])
    except (OSError, ValueError) as exc:
        raise AdapterError("package.json unreadable", [str(path), type(exc).__name__]) from exc
    if not isinstance(data, dict):
        raise AdapterError("package.json is not an object", [str(path)])
    return data


def detect(rel: str, files: set[str], path: Path) -> Project | None:
    if "package.json" not in files:
        return None
    pkg = _package(path)
    deps = {**(pkg.get("dependencies") or {}), **(pkg.get("devDependencies") or {})}
    framework = "vitest" if "vitest" in deps else "jest" if "jest" in deps else "none"
    if "pnpm-lock.yaml" in files:
        tool, lock = "pnpm", "pnpm-lock.yaml"
    elif "package-lock.json" in files:
        tool, lock = "npm", "package-lock.json"
    elif "yarn.lock" in files:
        tool, lock = "yarn", "yarn.lock"
    else:
        tool, lock = "npm", None
    features = []
    if files & ESLINT_CONFIGS or "eslint" in deps:
        features.append("eslint")
    if "tsconfig.json" in files:
        features.append("typescript")
    if isinstance(pkg.get("scripts"), dict) and "build" in pkg["scripts"]:
        features.append("build")
    return Project("node", rel, tool, framework, lock, tuple(features))


def commands(p: Project, tests: list[str] | None, report: str) -> list[Command]:
    tests = [safe_rel(t) for t in (tests or [])]
    if p.tool == "yarn":
        raise AdapterError("yarn projects are not supported; use npm or pnpm", [p.root])
    out = []
    if p.tool == "pnpm":
        out.append(Command("prepare", ("pnpm", "install", "--frozen-lockfile", "--ignore-scripts"), p.root, 900,
                           network=True))
    elif p.lockfile:
        out.append(Command("prepare", ("npm", "ci", "--ignore-scripts", "--no-audit", "--no-fund"), p.root, 900,
                           network=True))
    else:
        out.append(Command("prepare", ("npm", "install", "--ignore-scripts", "--no-audit", "--no-fund"), p.root, 900,
                           network=True))
    if p.framework == "vitest":
        out.append(Command("test", ("npx", "--no-install", "vitest", "run", "--reporter=junit",
                                    f"--outputFile={report}", *tests), p.root, 1800, report=report,
                           report_format="junit"))
    elif p.framework == "jest":
        jreport = report.rsplit(".", 1)[0] + ".json"
        out.append(Command("test", ("npx", "--no-install", "jest", "--ci", "--json", f"--outputFile={jreport}",
                                    *tests), p.root, 1800, report=jreport, report_format="jest-json"))
    if "typescript" in p.features:
        out.append(Command("typecheck", ("npx", "--no-install", "tsc", "--noEmit"), p.root, 600))
    if "eslint" in p.features:
        out.append(Command("lint", ("npx", "--no-install", "eslint", ".", "--format", "json"), p.root, 600))
    if "build" in p.features:
        out.append(Command("build", ("npm", "run", "build"), p.root, 900))
    return out
