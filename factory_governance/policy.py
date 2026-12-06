"""Core minimum controls and path rules.

Client contracts may only strengthen these minimums, never weaken them.
The policy itself is versioned and bound into authorizations by digest.
"""

import re
from functools import lru_cache

from factory_governance.canonical import digest

PROFILES = ("standard", "business", "critical")

VALIDATION_KINDS = (
    "red_tests", "green_tests", "regression", "lint", "typecheck", "coverage",
    "gitleaks", "semgrep", "osv_scanner", "zizmor", "threat_model",
    "review", "audit",
)

# Which state each validation kind gates (see state.py).
STAGE_OF_KIND = {
    "red_tests": "RED_VERIFIED",
    "green_tests": "GREEN_VERIFIED", "regression": "GREEN_VERIFIED", "lint": "GREEN_VERIFIED",
    "typecheck": "GREEN_VERIFIED", "coverage": "GREEN_VERIFIED",
    "gitleaks": "SECURITY_VERIFIED", "semgrep": "SECURITY_VERIFIED",
    "osv_scanner": "SECURITY_VERIFIED", "zizmor": "SECURITY_VERIFIED",
    "threat_model": "SECURITY_VERIFIED",
    "review": "REVIEWED", "audit": "AUDITED",
}

_BASE_VALIDATIONS = ("red_tests", "green_tests", "regression", "gitleaks", "semgrep",
                     "osv_scanner", "review", "audit")

CORE_POLICY = {
    "policy_version": "factory.core-policy/v3",
    "absolute_max_rework": 2,
    "auto_merge_allowed": False,
    "default_auditor": {
        "provider": "opencode",
        "model": "mimo-v2.6-pro",
        "model_family": "xiaomi",
        "opencode_model": "opencode-go/mimo-v2.6-pro",
    },
    "required_validations": {
        "standard": list(_BASE_VALIDATIONS),
        "business": list(_BASE_VALIDATIONS) + ["zizmor", "coverage"],
        "critical": list(_BASE_VALIDATIONS) + ["zizmor", "coverage", "threat_model"],
    },
    "min_human_approvals": {"standard": 1, "business": 1, "critical": 1},
    "require_codeowner": {"standard": False, "business": False, "critical": True},
    "distinct_model_family_required": {"standard": False, "business": True, "critical": True},
    "budget_caps": {
        "max_runs_per_day": 20,
        "max_minutes_per_run": 120,
        "max_agent_invocations_per_task": 12,
    },
    "protected_paths": [
        ".github/**", ".factory/**", "factory_governance/**",
        "AGENTS.md", "CLAUDE.md", ".claude/**", "CODEOWNERS",
        ".gitleaks.toml", ".gitleaksignore", ".semgrep/**", ".semgrepignore",
        "osv-scanner.toml", "**/*.lock", "**/package-lock.json", "**/pnpm-lock.yaml",
        # v2: Skills Engine, agent instructions at any depth, integrity configuration.
        "factory_skills/**", ".agents/**", ".codex/**",
        "**/.claude/**", "**/.agents/**", "**/.codex/**",
        "**/AGENTS.md", "**/CLAUDE.md", "**/SKILL.md",
        ".gitattributes", "**/.gitattributes", ".gitmodules",
    ],
}


def policy_digest() -> str:
    return digest(CORE_POLICY)


def profile_rank(profile: str) -> int:
    return PROFILES.index(profile)


# ---- paths -----------------------------------------------------------------

# Also the Next.js App Router segment syntax: [param], [[...param]], (group) and @slot.
# These characters are literal in factory globs (_glob_regex escapes them) and need no
# quoting: commands receive paths as argv, never through a shell.
_SAFE_PATH = re.compile(r"^[A-Za-z0-9_.\-*/?\[\]()@]+$")


# Windows device names alias devices in any directory, with or without extension.
_WINDOWS_DEVICE = re.compile(r"^(con|prn|aux|nul|com[0-9]|lpt[0-9])(\..*)?$", re.IGNORECASE)


def path_is_safe(pattern: str) -> bool:
    """Repo-relative POSIX pattern: no absolute path, no '..', no backslash.

    Also refuses Windows aliasing forms: a segment ending in '.' (Windows strips
    it, so 'AGENTS.md.' opens 'AGENTS.md') and device names such as 'nul.txt'.
    Spaces, ':' (drive letters, alternate data streams) and '~' (8.3 short
    names) are already outside the allowed character set.
    """
    if not pattern or pattern.startswith("/") or not _SAFE_PATH.fullmatch(pattern):
        return False
    parts = pattern.split("/")
    return all(p not in ("", ".", "..") and not p.endswith(".") and not _WINDOWS_DEVICE.fullmatch(p)
               for p in parts)


@lru_cache(maxsize=512)
def _glob_regex(pattern: str) -> re.Pattern:
    out, i = [], 0
    while i < len(pattern):
        if pattern.startswith("**/", i):
            out.append("(?:.*/)?")
            i += 3
        elif pattern.startswith("**", i):
            out.append(".*")
            i += 2
        elif pattern[i] == "*":
            out.append("[^/]*")
            i += 1
        elif pattern[i] == "?":
            out.append("[^/]")
            i += 1
        else:
            out.append(re.escape(pattern[i]))
            i += 1
    return re.compile("^" + "".join(out) + "$")


def path_matches(pattern: str, path: str) -> bool:
    return bool(_glob_regex(pattern).fullmatch(path))


def protected_match(pattern: str, path: str) -> bool:
    """Case-insensitive match for protected paths.

    Windows and macOS file systems are usually case-insensitive, so 'agents.md'
    or '.CLAUDE/x' must count as protected. Write scope stays case-sensitive:
    this is stricter, never looser.
    """
    return path_matches(pattern.casefold(), path.casefold())


def _literal_prefix(pattern: str) -> str:
    cut = min([i for i in (pattern.find("*"), pattern.find("?")) if i >= 0], default=len(pattern))
    return pattern[:cut]


def scope_conflicts(scope_pattern: str, protected: list[str]) -> list[str]:
    """Conservative static overlap between a write-scope pattern and protected paths.

    Literal scope: conflicts if any protected pattern matches it.
    Glob scope: must have a non-empty directory prefix; conflicts if its prefix
    and a protected pattern's prefix overlap. Suffix-only protected patterns
    (e.g. "**/*.lock") cannot be decided statically and are enforced on the
    concrete changed paths by check_changed_paths().
    """
    conflicts = []
    scope_pattern = scope_pattern.casefold()
    wild = _literal_prefix(scope_pattern) != scope_pattern
    sp = _literal_prefix(scope_pattern)
    if wild and "/" not in sp:
        return ["<scope too broad: glob needs a directory prefix>"]
    for prot in protected:
        if not wild:
            if protected_match(prot, scope_pattern):
                conflicts.append(prot)
            continue
        pp = _literal_prefix(prot.casefold())
        if pp and (pp.startswith(sp) or sp.startswith(pp)):
            conflicts.append(prot)
    return conflicts


def check_changed_paths(paths: list[str], write_scope: list[str], protected: list[str]) -> list[str]:
    """Errors for concrete changed paths outside scope or inside protected paths."""
    errors = []
    for path in sorted(set(paths)):
        if not path_is_safe(path) or any(c in path for c in "*?"):
            errors.append(f"{path}: unsafe path")
            continue
        hit = [p for p in protected if protected_match(p, path)]
        if hit:
            errors.append(f"{path}: protected by {hit[0]}")
        elif not any(path_matches(s, path) for s in write_scope):
            errors.append(f"{path}: outside authorized write scope")
    return errors
