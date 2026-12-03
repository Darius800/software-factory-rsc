"""PHP adapter: Composer, PHPUnit, php -l, dependencies, WordPress plugins and themes.

Composer runs with --no-scripts --no-plugins so dependency installation does not
execute package scripts. WordPress integration suites that need a database
(wp-phpunit) are not run; plain PHPUnit tests and lint are.
"""

import json
import re
from pathlib import Path

from factory_adapters.base import Command, Project, safe_rel

_WP_PLUGIN = re.compile(rb"^\s*\*?\s*Plugin Name\s*:", re.M)
_WP_THEME = re.compile(rb"^\s*Theme Name\s*:", re.M)
MAX_LINT_FILES = 2000


def _is_wordpress(files: set[str], path: Path) -> bool:
    if "wp-config.php" in files or "wp-content" in {p.name for p in path.iterdir() if p.is_dir()}:
        return True
    if "style.css" in files and _WP_THEME.search((path / "style.css").read_bytes()[:8192]):
        return True
    for f in sorted(files):
        if f.endswith(".php") and _WP_PLUGIN.search((path / f).read_bytes()[:8192]):
            return True
    return False


def detect(rel: str, files: set[str], path: Path) -> Project | None:
    wordpress = _is_wordpress(files, path) if any(f.endswith((".php", ".css")) for f in files) else False
    if "composer.json" not in files and not wordpress:
        return None
    framework = "none"
    if "composer.json" in files:
        try:
            data = json.loads((path / "composer.json").read_bytes()[:1048576])
        except ValueError:
            data = {}
        deps = {**(data.get("require") or {}), **(data.get("require-dev") or {})} if isinstance(data, dict) else {}
        if "phpunit/phpunit" in deps:
            framework = "phpunit"
    lock = "composer.lock" if "composer.lock" in files else None
    return Project("php", rel, "composer", framework, lock, ("wordpress",) if wordpress else ())


def php_files(root: Path) -> list[str]:
    out = []
    for p in sorted(root.rglob("*.php")):
        rel = p.relative_to(root).as_posix()
        if p.is_symlink() or any(part in ("vendor", "node_modules", ".git") for part in p.parts):
            continue
        out.append(rel)
        if len(out) >= MAX_LINT_FILES:
            break
    return out


def commands(p: Project, tests: list[str] | None, report: str, files: list[str] = ()) -> list[Command]:
    tests = [safe_rel(t) for t in (tests or [])]
    out = []
    if p.framework != "none" or p.lockfile:
        out.append(Command("prepare", ("composer", "install", "--no-interaction", "--no-scripts", "--no-plugins",
                                       "--prefer-dist", "--no-progress"), p.root, 900, network=True))
    for f in files:
        out.append(Command("syntax", ("php", "-l", safe_rel(f)), p.root, 60))
    if p.framework == "phpunit":
        out.append(Command("test", ("php", "vendor/bin/phpunit", "--log-junit", report, *tests), p.root, 1800,
                           report=report, report_format="junit"))
    return out
