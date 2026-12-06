"""Scanner execution, parsing, Core policy and the blocking decision.

Trust rules:
- Rules and configuration come only from factory_security/config and
  factory_security/rules (Core). Candidate files such as .gitleaks.toml,
  .gitleaksignore, .semgrepignore, osv-scanner.toml, .github/actionlint.yaml,
  .shellcheckrc or zizmor.yml are never used.
- Inline suppressions are neutralized: gitleaks:allow (--ignore-gitleaks-allow),
  nosemgrep (--disable-nosem); shellcheck and zizmor directives are stripped from
  a private copy before scanning.
- A scanner that errors, times out, is missing or prints unparseable output is
  ERROR or SKIPPED. Neither ever counts as a pass.
"""

import hashlib
import hmac
import json
import os
import re
import shutil
import subprocess
import tempfile
import time
from dataclasses import dataclass, field
from collections import Counter
from pathlib import Path
from typing import Any

from factory_governance.schema import IDENT, LOGIN, TIMESTAMP, Const, List, Obj, Str, validate
from factory_security import SecurityError
from factory_security.tools import TOOLS, binary_name

CORE = Path(__file__).resolve().parent
CONFIG = CORE / "config"
RULES = CORE / "rules"
SCANNERS = ("gitleaks", "semgrep", "osv-scanner", "zizmor", "actionlint", "shellcheck")
_COMPARISON_KEY = os.urandom(32)  # process-local; never persisted or exposed in evidence
STATUSES = ("PASS", "FAIL", "ERROR", "NOT_APPLICABLE", "SKIPPED")
# Governance evidence kind fed by each scanner (actionlint and shellcheck feed "lint").
EVIDENCE_KIND = {"gitleaks": "gitleaks", "semgrep": "semgrep", "osv-scanner": "osv_scanner",
                 "zizmor": "zizmor", "actionlint": "lint", "shellcheck": "lint"}
SKIP_DIRS = {".git", "node_modules", "vendor", ".venv", "venv", "__pycache__", "dist", "build", "target"}
# Give module variants a canonical scanner suffix in a separate private copy.
# Some Semgrep versions do not select .mts/.cts by extension.
SEMGREP_MODULE_SUFFIX = {".mjs": ".js", ".cjs": ".js", ".mts": ".ts", ".cts": ".ts"}
SEMGREP_EXT = {".py", ".js", ".jsx", ".ts", ".tsx", ".java", ".php", ".go", ".rb", *SEMGREP_MODULE_SUFFIX}
MANIFESTS = {"requirements.txt", "poetry.lock", "Pipfile.lock", "uv.lock", "package-lock.json", "pnpm-lock.yaml",
             "yarn.lock", "composer.lock", "pom.xml", "gradle.lockfile", "build.gradle", "build.gradle.kts",
             "go.mod", "Cargo.lock", "Gemfile.lock"}

# Core minimum blocking policy. Profiles only add; never remove.
POLICY = {
    "policy_version": "factory.security-policy/v1",
    "mandatory": {"standard": list(SCANNERS), "business": list(SCANNERS), "critical": list(SCANNERS)},
    "block": {
        "gitleaks": {"standard": ["any"], "business": ["any"], "critical": ["any"]},
        "semgrep": {"standard": ["ERROR"], "business": ["ERROR", "WARNING"], "critical": ["ERROR", "WARNING"]},
        "osv-scanner": {"standard": 9, "business": 7, "critical": 4},          # CVSS base score >=
        "zizmor": {"standard": [], "business": ["high", "medium"], "critical": ["high", "medium", "low"]},
        "actionlint": {"standard": ["any"], "business": ["any"], "critical": ["any"]},
        "shellcheck": {"standard": ["error"], "business": ["error", "warning"], "critical": ["error", "warning"]},
    },
    "unknown_cvss": 7.0,            # a vulnerability without a CVSS score counts as high
    "exceptions_forbidden": ["gitleaks"],
}

EXCEPTIONS_SCHEMA = Obj({
    "schema_version": (Const("factory.security-exceptions/v1"), True),
    "exceptions": (List(Obj({
        "tool": (Str(enum=SCANNERS), True),
        "fingerprint": (Str(pattern=r"^[0-9a-f]{64}$"), True),
        "reason": (Str(max_len=500), True),
        "approved_by": (Str(pattern=LOGIN), True),
        "expires_at": (Str(pattern=TIMESTAMP), True),
        "spec_id": (Str(pattern=r"^[A-Z]{2,6}-[0-9]{4}$"), False),
    }), max_items=200, unique_key="fingerprint"), True),
})


@dataclass
class Finding:
    tool: str
    rule: str
    severity: str
    path: str
    line: int
    message: str
    cvss: float | None = None
    fingerprint: str = ""
    blocking: bool = False
    disposition: str = "new"            # new | preexisting | excepted
    comparison_key: str = field(default="", repr=False, compare=False)

    def compute_fingerprint(self) -> str:
        # Line-insensitive: survives unrelated edits above the finding.
        self.fingerprint = hashlib.sha256(f"{self.tool}\0{self.rule}\0{self.path}\0{self.message}".encode()).hexdigest()
        return self.fingerprint


@dataclass
class ToolResult:
    tool: str
    version: str
    status: str
    exit_code: int | None
    reason: str = ""
    duration_s: float = 0.0
    findings: list[Finding] = field(default_factory=list)
    raw_sha256: str | None = None


# ---- applicability ---------------------------------------------------------

def _walk(root: Path, include_paths: set[str] | None = None):
    included = {Path(p).as_posix() for p in include_paths} if include_paths is not None else None
    for dirpath, dirnames, filenames in os.walk(root):
        current = Path(dirpath)
        rel_dir = current.relative_to(root).as_posix()
        dirnames[:] = sorted(d for d in dirnames if d != ".git" and not (current / d).is_symlink()
                             and ((included is None and d not in SKIP_DIRS)
                                  or (included is not None and any(
                                      p.startswith((rel_dir + "/" if rel_dir != "." else "") + d + "/")
                                      for p in included))))
        for name in sorted(filenames):
            path = current / name
            rel = path.relative_to(root).as_posix()
            if included is None or rel in included:
                yield path


def applicability(root: Path, include_paths: set[str] | None = None) -> dict[str, str | None]:
    """None = applicable; otherwise the deterministic reason it is not."""
    files = [p for p in _walk(root, include_paths) if not p.is_symlink()]
    rel = [p.relative_to(root).as_posix() for p in files]
    workflows = [r for r in rel if re.fullmatch(r"\.github/workflows/[^/]+\.ya?ml", r)]
    shells = [p for p in files if p.suffix in (".sh", ".bash") or _shebang_shell(p)]
    return {
        "gitleaks": None,
        "semgrep": None if any(p.suffix in SEMGREP_EXT for p in files) else "no source files Semgrep covers",
        "osv-scanner": None if any(p.name in MANIFESTS for p in files) else "no dependency manifest or lockfile",
        "zizmor": None if workflows else "no GitHub Actions workflows",
        "actionlint": None if workflows else "no GitHub Actions workflows",
        "shellcheck": None if shells else (
            "no shell scripts; inline workflow run blocks are checked by actionlint"
            if workflows else "no shell scripts or workflows"),
    }


def _shebang_shell(p: Path) -> bool:
    try:
        with open(p, "rb") as fh:
            head = fh.read(64)
    except OSError:
        return False
    return bool(re.match(rb"#!\s*/(usr/)?bin/(env\s+)?(ba|da|k)?sh\b", head))


# ---- private copy with suppressions neutralized -----------------------------

# Candidate scanner configuration is renamed in the private copy: still scanned as content,
# never read as configuration.
CANDIDATE_CONFIGS = {".gitleaks.toml", ".gitleaksignore", ".semgrepignore", ".semgrep.yml", "osv-scanner.toml",
                     ".shellcheckrc", "shellcheckrc", "zizmor.yml", ".github/zizmor.yml", ".github/actionlint.yaml",
                     ".github/actionlint.yml"}
_DIRECTIVES = re.compile(rb"(#\s*shellcheck\s+(disable|source|shell)=|#\s*zizmor\s*:\s*ignore)", re.I)


def private_copy(root: Path, dest: Path, include_paths: set[str] | None = None) -> Path:
    """Copy the tree without symlinks; neutralize shellcheck and zizmor directives."""
    for src in _walk(root, include_paths):
        if src.is_symlink() or not src.is_file():
            continue
        rel = src.relative_to(root).as_posix()
        name = rel + ".factory-neutralized" if rel in CANDIDATE_CONFIGS or src.name in CANDIDATE_CONFIGS else rel
        out = dest / name
        if out.exists() or out.is_symlink():
            raise SecurityError("scanner config neutralization path collision", [rel])
        out.parent.mkdir(parents=True, exist_ok=True)
        data = src.read_bytes()
        if src.suffix in (".sh", ".bash", ".yml", ".yaml") or _shebang_shell(src):
            data = _DIRECTIVES.sub(b"# directive-removed-by-factory", data)
        out.write_bytes(data)
    return dest


# ---- execution ---------------------------------------------------------------

def _run(cmd: list[str], timeout: int, cwd: Path | None = None) -> tuple[int | None, bytes, bytes, float, str]:
    env = {"PATH": os.environ.get("PATH", ""), "HOME": tempfile.gettempdir(), "SEMGREP_SEND_METRICS": "off",
           "SEMGREP_ENABLE_VERSION_CHECK": "0", "NO_COLOR": "1"}
    if os.name == "nt":
        env["SYSTEMROOT"] = os.environ.get("SYSTEMROOT", "C:\\Windows")
    start = time.monotonic()
    try:
        proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return None, b"", b"", time.monotonic() - start, f"timeout after {timeout}s"
    except OSError as exc:
        return None, b"", b"", time.monotonic() - start, f"cannot execute: {exc.strerror}"
    return proc.returncode, proc.stdout, proc.stderr, time.monotonic() - start, ""


def _commands(tool: str, exe: Path, target: Path, out: Path,
              bin_dir: Path | None = None, include_paths: set[str] | None = None) -> tuple[list[str], Path | None]:
    if tool == "gitleaks":
        report = out / "gitleaks.json"
        return [str(exe), "dir", str(target), "--config", str(CONFIG / "gitleaks.toml"),
                "--gitleaks-ignore-path", str(CONFIG / "empty.gitleaksignore"), "--ignore-gitleaks-allow",
                "--report-format", "json", "--report-path", str(report), "--exit-code", "1",
                "--no-banner", "--redact", "--log-level", "error", "--max-target-megabytes", "5"], report
    if tool == "semgrep":
        return [str(exe), "scan", "--config", str(RULES / "semgrep"), "--json", "--metrics", "off",
                "--disable-nosem", "--no-git-ignore", "--disable-version-check", "--timeout", "60",
                "--error", str(target)], None
    if tool == "osv-scanner":
        return [str(exe), "scan", "source", "--recursive", "--format", "json",
                "--config", str(CONFIG / "osv-scanner.toml"), str(target)], None
    if tool == "zizmor":
        return [str(exe), "--offline", "--format", "json", "--no-progress",
                "--config", str(CONFIG / "zizmor.yml"), str(target)], None
    if tool == "actionlint":
        workflows = sorted(str(p) for p in (target / ".github" / "workflows").glob("*.y*ml"))
        shellcheck = _find("shellcheck", bin_dir)
        if shellcheck is None:
            raise SecurityError("ShellCheck integration is required for workflow run blocks")
        return [str(exe), "-config-file", str(CONFIG / "actionlint.yaml"), "-format", "{{json .}}", "-no-color",
                f"-shellcheck={shellcheck}", "-pyflakes=", *workflows], None
    if tool == "shellcheck":
        scripts = sorted(str(p) for p in _walk(target, include_paths) if p.suffix in (".sh", ".bash") or _shebang_shell(p))
        return [str(exe), "--norc", "-f", "json1", "-x", *scripts], None
    raise SecurityError("unknown scanner", [tool])


def run_scanner(tool: str, target: Path, bin_dir: Path | None, out: Path, timeout: int = 600,
                include_paths: set[str] | None = None) -> ToolResult:
    version = TOOLS[tool]["version"]
    reason = applicability(target, include_paths)[tool]
    if reason:
        return ToolResult(tool, version, "NOT_APPLICABLE", None, reason)
    exe = _find(tool, bin_dir)
    if exe is None:
        return ToolResult(tool, version, "SKIPPED", None, "scanner binary not installed")
    if tool == "semgrep":
        modules = [p.relative_to(target).as_posix() for p in _walk(target, include_paths)
                   if p.is_file() and not p.is_symlink() and p.suffix in SEMGREP_MODULE_SUFFIX]
        if modules:
            # Never rename the shared scanner tree or the candidate. Keep a
            # private one-to-one mapping and fail closed on alias collisions.
            with tempfile.TemporaryDirectory(prefix="factory-semgrep-") as work:
                try:
                    isolated = private_copy(target, Path(work) / "tree", include_paths)
                    # Without a .semgrepignore (the candidate's own is renamed by private_copy),
                    # Semgrep applies its default ignore list (test/, tests/, build/, vendor/...)
                    # and skips aliased modules there. An explicit empty one replaces that list,
                    # so every module the coverage check below requires is scanned.
                    ignore = isolated / ".semgrepignore"
                    if ignore.exists() or ignore.is_symlink():
                        raise SecurityError("Semgrep ignore file collides", [".semgrepignore"])
                    ignore.write_bytes(b"")
                    aliases = {}
                    for relative in modules:
                        source = isolated / relative
                        alias = source.with_name(source.name + SEMGREP_MODULE_SUFFIX[source.suffix])
                        if not source.is_file() or alias.exists() or alias.is_symlink():
                            raise SecurityError("Semgrep module alias missing or collides", [relative])
                        source.rename(alias)
                        aliases[alias.relative_to(isolated).as_posix()] = relative
                except (OSError, SecurityError) as exc:
                    return ToolResult(tool, version, "ERROR", None, str(exc))
                return _execute_scanner(tool, version, exe, isolated, out, bin_dir, timeout, None, aliases)
    return _execute_scanner(tool, version, exe, target, out, bin_dir, timeout, include_paths)


def _execute_scanner(tool, version, exe, target, out, bin_dir, timeout, include_paths, aliases=None):
    try:
        cmd, report = _commands(tool, exe, target, out, bin_dir, include_paths)
    except SecurityError as exc:
        return ToolResult(tool, version, "ERROR", None, str(exc))
    code, stdout, stderr, duration, err = _run(cmd, timeout)
    if err:
        return ToolResult(tool, version, "ERROR", code, err, duration)
    raw = report.read_bytes() if report and report.exists() else stdout
    try:
        findings, error = PARSERS[tool](code, raw, target)
        if aliases and not error:
            scanned = json.loads(raw)["paths"]["scanned"]
            if (not isinstance(scanned, list) or not all(isinstance(p, str) for p in scanned)
                    or not set(aliases) <= {_rel(p, target) for p in scanned}):
                return ToolResult(tool, version, "ERROR", code,
                                  "Semgrep report omitted a required module source", duration)
            for finding in findings:
                finding.path = aliases.get(finding.path, finding.path)
    except (ValueError, KeyError, TypeError) as exc:
        return ToolResult(tool, version, "ERROR", code, f"unparseable output: {type(exc).__name__}", duration)
    if error:
        return ToolResult(tool, version, "ERROR", code, error + _tail(stderr), duration)
    for f in findings:
        f.compute_fingerprint()
    return ToolResult(tool, version, "PASS", code, "", duration, findings, hashlib.sha256(raw).hexdigest())


def _tail(stderr: bytes) -> str:
    text = stderr.decode("utf-8", "replace").strip().splitlines()
    return f" ({text[-1][:200]})" if text else ""


def _find(tool: str, bin_dir: Path | None) -> Path | None:
    name = binary_name(tool) if tool != "semgrep" else ("semgrep.exe" if os.name == "nt" else "semgrep")
    candidates = []
    if bin_dir:
        candidates += [Path(bin_dir) / name, Path(bin_dir) / "semgrep-venv" / "bin" / name]
    for c in candidates:
        if c.is_file():
            return c
    found = shutil.which(name)
    return Path(found) if found and bin_dir is None else None


# ---- parsers: (exit_code, raw, target) -> (findings, error) -------------------

def _rel(path: str, target: Path) -> str:
    p = Path(path)
    try:
        return p.resolve().relative_to(target.resolve()).as_posix()
    except ValueError:
        return Path(path).as_posix()


def parse_gitleaks(code, raw, target):
    if code not in (0, 1):
        return [], f"gitleaks exit {code}"
    data = json.loads(raw or b"[]")
    if not isinstance(data, list) or (code == 1 and not data):
        return [], "gitleaks report inconsistent with exit code"
    findings = []
    for d in data:
        relative = _rel(d["File"], target)
        line_number = int(d["StartLine"])
        finding = Finding("gitleaks", d["RuleID"], "secret", relative, line_number,
                          d.get("Description", "secret"))
        # Hash the finding's source line in memory: Gitleaks reports are redacted,
        # and raw secret values must never enter serialized evidence.
        try:
            source_line = (target / relative).read_bytes().splitlines()[line_number - 1]
        except (OSError, IndexError):
            source_line = b""
        finding.comparison_key = (hmac.new(_COMPARISON_KEY, source_line, hashlib.sha256).hexdigest()
                                  if source_line else "")
        findings.append(finding)
    return findings, None


def parse_semgrep(code, raw, target):
    if code not in (0, 1):
        return [], f"semgrep exit {code}"
    data = json.loads(raw)
    fatal = [e for e in data.get("errors", []) if str(e.get("level", "")).lower() == "error"
             and e.get("type") not in ("Syntax error", "Lexical error", "PartialParsing")]
    if fatal:
        return [], f"semgrep reported {len(fatal)} fatal error(s)"
    findings = []
    for r in data["results"]:
        finding = Finding("semgrep", r["check_id"].rsplit(".", 1)[-1], r["extra"]["severity"].upper(),
                          _rel(r["path"], target), int(r["start"]["line"]), r["extra"]["message"][:300])
        matched = str(r.get("extra", {}).get("lines", "")).encode()
        finding.comparison_key = hmac.new(_COMPARISON_KEY, matched, hashlib.sha256).hexdigest() if matched else ""
        findings.append(finding)
    return findings, None


def parse_osv(code, raw, target):
    if code == 128:                     # no package sources found
        return [], None
    if code not in (0, 1):
        return [], f"osv-scanner exit {code}"
    data = json.loads(raw)
    findings = []
    for res in data.get("results", []):
        source = _rel(res["source"]["path"], target)
        for pkg in res.get("packages", []):
            name = f"{pkg['package']['name']}@{pkg['package'].get('version', '?')}"
            groups = {v: g.get("max_severity") for g in pkg.get("groups", []) for v in g.get("ids", [])}
            for vuln in pkg.get("vulnerabilities", []):
                score = groups.get(vuln["id"])
                cvss = float(score) if score not in (None, "") else None
                findings.append(Finding("osv-scanner", vuln["id"], "vulnerability", source, 0,
                                        f"{name}: {vuln.get('summary', vuln['id'])}"[:300], cvss))
    if code == 1 and not findings:
        return [], "osv-scanner report inconsistent with exit code"
    return findings, None


def parse_zizmor(code, raw, target):
    if code not in (0, 10, 11, 12, 13, 14):
        return [], f"zizmor exit {code}"
    out = []
    for f in json.loads(raw):
        loc = (f.get("locations") or [{}])[0]
        sym = loc.get("symbolic", {})
        key = sym.get("key", {}).get("Local", {}).get("given_path") or sym.get("key", {}).get("Local", {}).get("prefix", "")
        line = (loc.get("concrete", {}).get("location", {}).get("start_point", {}) or {}).get("row", -1) + 1
        out.append(Finding("zizmor", f["ident"], str(f["determinations"]["severity"]).lower(),
                           _rel(key, target) if key else "?", line, f.get("desc", f["ident"])[:300]))
    return out, None


def parse_actionlint(code, raw, target):
    if code not in (0, 1):
        return [], f"actionlint exit {code}"
    data = json.loads(raw or b"[]") or []
    return [Finding("actionlint", e.get("kind", "error"), "error", _rel(e["filepath"], target), int(e["line"]),
                    e["message"][:300]) for e in data], None


def parse_shellcheck(code, raw, target):
    if code not in (0, 1):
        return [], f"shellcheck exit {code}"
    data = json.loads(raw)
    return [Finding("shellcheck", f"SC{c['code']}", c["level"], _rel(c["file"], target), int(c["line"]),
                    c["message"][:300]) for c in data.get("comments", [])], None


PARSERS = {"gitleaks": parse_gitleaks, "semgrep": parse_semgrep, "osv-scanner": parse_osv,
           "zizmor": parse_zizmor, "actionlint": parse_actionlint, "shellcheck": parse_shellcheck}


# ---- policy and decision -------------------------------------------------------

def is_blocking(f: Finding, profile: str) -> bool:
    rule = POLICY["block"][f.tool][profile]
    if f.tool == "osv-scanner":
        return (f.cvss if f.cvss is not None else POLICY["unknown_cvss"]) >= rule
    return "any" in rule or f.severity in rule


def load_exceptions(doc: dict | None, approvers: list[str], now: str) -> dict[tuple[str, str], dict]:
    if doc is None:
        return {}
    errors = validate(EXCEPTIONS_SCHEMA, doc)
    if errors:
        raise SecurityError("security exceptions invalid", errors)
    out = {}
    for e in doc["exceptions"]:
        if e["tool"] in POLICY["exceptions_forbidden"]:
            raise SecurityError("exceptions are not allowed for this scanner", [e["tool"]])
        if e["approved_by"] not in approvers:
            raise SecurityError("exception not approved by a declared human approver", [e["approved_by"]])
        if e["expires_at"] > now:
            out[(e["tool"], e["fingerprint"])] = e
    return out


def decide(results: list[ToolResult], profile: str, baseline: list[ToolResult] | None = None,
           exceptions: dict | None = None) -> dict[str, Any]:
    """Blocking decision. A mandatory scanner that is ERROR or SKIPPED is never a GO."""
    if profile not in POLICY["mandatory"]:
        raise SecurityError("unknown profile", [profile])
    exceptions = exceptions or {}
    base_fp = Counter((f.tool, f.fingerprint, f.comparison_key) for r in (baseline or []) for f in r.findings)
    by_tool = {r.tool: r for r in results}
    reasons = []
    for tool in POLICY["mandatory"][profile]:
        r = by_tool.get(tool)
        if r is None:
            reasons.append(f"{tool}: not run")
            continue
        if r.status in ("ERROR", "SKIPPED"):
            reasons.append(f"{tool}: {r.status} ({r.reason})")
            continue
        for f in r.findings:
            f.disposition = "new"
            if (f.tool, f.fingerprint) in exceptions:
                f.disposition = "excepted"
            else:
                identity = (f.tool, f.fingerprint, f.comparison_key)
                if base_fp[identity] > 0:
                    f.disposition = "preexisting"
                    base_fp[identity] -= 1
            f.blocking = f.disposition == "new" and is_blocking(f, profile)
        if any(f.blocking for f in r.findings):
            r.status = "FAIL"
            reasons.append(f"{tool}: {sum(f.blocking for f in r.findings)} blocking finding(s)")
    inconclusive = any(by_tool.get(t) is None or by_tool[t].status in ("ERROR", "SKIPPED")
                       for t in POLICY["mandatory"][profile])
    verdict = "ERROR" if inconclusive else ("FAIL" if reasons else "PASS")
    return {"verdict": verdict, "reasons": reasons, "profile": profile, "policy_version": POLICY["policy_version"]}


def scan(target: Path, profile: str, bin_dir: Path | None, work: Path, timeout: int = 600,
         include_paths: set[str] | None = None) -> list[ToolResult]:
    """Scan a private, suppression-free copy of target with every scanner."""
    copy = private_copy(Path(target), Path(work) / "tree", include_paths)
    out = Path(work) / "reports"
    out.mkdir(parents=True, exist_ok=True)
    return [run_scanner(t, copy, bin_dir, out, timeout, include_paths) for t in SCANNERS]



def scan_reviewed_maven(pins, bin_dir, work, timeout=600):
    """Scan the exact reviewed closure separately from candidate manifests.

    A successful extraction must enumerate every approved coordinate. A
    missing, extra or duplicate package or empty extraction is inconclusive.
    No candidate ignore rules or baseline exemption apply to this inventory.
    """
    from factory_exec.java_dependencies import validate_pins
    validate_pins(pins)
    return _scan_reviewed_maven_components(pins, bin_dir, work, timeout)


def scan_reviewed_java_repository(pins, bin_dir, work, timeout=600):
    """Scan every distinct native repository coordinate, including POM-only BOMs.

    Unlike an oracle classpath, the native closure may contain multiple versions
    of one artifact. Preserve each coordinate and never drop plugin artifacts.
    """
    from factory_exec.java_repository import validate_repository_pins
    validate_repository_pins(pins)
    components = {}
    for pin in pins:
        coordinate = (pin.group, pin.artifact, pin.version)
        # Prefer binary hash for the SBOM. The complete metadata and binary
        # inventory, including every hash, remains bound in the authorization.
        if coordinate not in components or pin.kind == "jar":
            components[coordinate] = pin
    return _scan_reviewed_maven_components(tuple(components.values()), bin_dir, work, timeout)


def scan_reviewed_archives(pins, manager, bin_dir, work, timeout=600):
    """Scan every reviewed npm/Packagist package independently of candidate files."""
    from urllib.parse import quote
    from factory_exec.native_packages import validate_pins
    validate_pins(pins, manager, multiple=manager == "pnpm")
    ecosystem, purl_type = ("npm", "npm") if manager == "pnpm" else ("Packagist", "composer")
    components = []
    for pin in pins:
        namespace, _, name = pin.name.rpartition("/")
        component = {"type": "library", "name": name,
                     "version": pin.version,
                     "purl": f"pkg:{purl_type}/{quote(pin.name, safe='/')}@{pin.version}",
                     "hashes": [{"alg": "SHA-512", "content": pin.sha512}]}
        if namespace:
            component["group"] = namespace
        components.append(component)
    expected = sorted((ecosystem, pin.name, pin.version) for pin in pins)
    return _scan_reviewed_components(components, expected, bin_dir, work, timeout,
                                     "reviewed-packages.cdx.json")


def _scan_reviewed_maven_components(pins, bin_dir, work, timeout):
    components = [{"type": "library", "group": pin.group, "name": pin.artifact,
                   "version": pin.version, "purl": f"pkg:maven/{pin.group}/{pin.artifact}@{pin.version}",
                   "hashes": [{"alg": "SHA-256", "content": pin.sha256}]} for pin in pins]
    expected = sorted(("Maven", pin.group + ":" + pin.artifact, pin.version) for pin in pins)
    return _scan_reviewed_components(components, expected, bin_dir, work, timeout,
                                     "reviewed-java.cdx.json")


def _scan_reviewed_components(components, expected, bin_dir, work, timeout, filename):
    version = TOOLS["osv-scanner"]["version"]
    exe = _find("osv-scanner", bin_dir)
    if not components or exe is None:
        return ToolResult("osv-scanner", version, "ERROR", None, "reviewed closure or scanner unavailable")
    work.mkdir(parents=True, exist_ok=False)
    sbom = work / filename
    sbom.write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.5",
                               "version": 1, "components": components}), encoding="utf-8")
    cmd = [str(exe), "scan", "source", "--all-packages", "--format", "json",
           "--config", str(CONFIG / "osv-scanner.toml"), "--lockfile", str(sbom)]
    code, raw, _, duration, err = _run(cmd, timeout, cwd=work)
    try:
        if err or code not in (0, 1):
            raise ValueError("scanner failed")
        data = json.loads(raw)
        packages = [row["package"] for result in data["results"] for row in result["packages"]]
        observed = sorted((row["ecosystem"], row["name"], row["version"]) for row in packages)
        if observed != expected or len(packages) != len(expected):
            raise ValueError("incomplete or unexpected package extraction")
        findings, error = parse_osv(code, raw, work)
        if error:
            raise ValueError("invalid scan result")
        for finding in findings:
            finding.path = filename
            finding.compute_fingerprint()
        return ToolResult("osv-scanner", version, "PASS", code, "reviewed dependency closure scanned",
                          duration, findings, hashlib.sha256(raw).hexdigest())
    except (ValueError, KeyError, TypeError, AttributeError):
        return ToolResult("osv-scanner", version, "ERROR", code,
                          "reviewed dependency closure scan inconclusive", duration)


def merge_maven_decision(results, decision, closure, profile, *, label="Java"):
    """Keep the existing OSV gate and add the separately scanned closure."""
    result = next(item for item in results if item.tool == "osv-scanner")
    if closure.status != "PASS":
        result.status = "ERROR"
        result.reason = f"reviewed {label} closure scan inconclusive"
        decision["verdict"] = "ERROR"
        decision["reasons"].append(f"osv-scanner: reviewed {label} closure inconclusive")
        return
    for finding in closure.findings:
        finding.blocking = is_blocking(finding, profile)
    result.findings.extend(closure.findings)
    result.raw_sha256 = hashlib.sha256(
        ((result.raw_sha256 or "") + ":" + closure.raw_sha256).encode()).hexdigest()
    if result.status in ("ERROR", "SKIPPED"):
        return
    result.reason = f"candidate manifests and reviewed {label} closure evaluated"
    if any(finding.blocking for finding in closure.findings):
        result.status = "FAIL"
        if decision["verdict"] != "ERROR":
            decision["verdict"] = "FAIL"
        decision["reasons"].append(f"osv-scanner: reviewed {label} closure has blocking findings")
    elif result.status == "NOT_APPLICABLE":
        result.status = "PASS"
        result.exit_code = closure.exit_code


def evidence_records(results: list[ToolResult], decision: dict, ctx: dict[str, Any]) -> list[dict[str, Any]]:
    """factory.evidence/v1 records (class execution) for each governance kind.

    ctx: spec_id, spec_digest, base_sha, candidate_sha, executor_identity, run{id, attempt, job}, produced_at.
    """
    from factory_governance.canonical import digest
    kinds: dict[str, list[ToolResult]] = {}
    for r in results:
        kinds.setdefault(EVIDENCE_KIND[r.tool], []).append(r)
    order = {"ERROR": 0, "SKIPPED": 0, "FAIL": 1, "PASS": 2, "NOT_APPLICABLE": 3}
    records = []
    for kind, rs in sorted(kinds.items()):
        worst = min(rs, key=lambda r: order[r.status])
        result = {"ERROR": "ERROR", "SKIPPED": "SKIPPED", "FAIL": "FAIL", "PASS": "PASS",
                  "NOT_APPLICABLE": "PASS"}[worst.status]
        payload = [{"tool": r.tool, "version": r.version, "status": r.status, "reason": r.reason,
                    "exit_code": r.exit_code, "raw_sha256": r.raw_sha256,
                    "findings": [{"rule": f.rule, "severity": f.severity, "path": f.path, "line": f.line,
                                  "fingerprint": f.fingerprint, "disposition": f.disposition,
                                  "blocking": f.blocking} for f in r.findings]} for r in rs]
        records.append({
            "schema_version": "factory.evidence/v1", "kind": kind, "spec_id": ctx["spec_id"],
            "spec_digest": ctx["spec_digest"], "base_sha": ctx["base_sha"], "candidate_sha": ctx["candidate_sha"],
            "content_digest": digest(payload), "criteria": [],
            "executor": {"identity": ctx["executor_identity"], "role": "executor", "class": "execution"},
            # Normalized: 0 only for PASS. Raw scanner exit codes stay in the payload.
            "result": result, "exit_code": 0 if result == "PASS" else 1,
            "run": ctx["run"], "artifacts": [{"name": f"{kind}.json", "sha256": digest(payload)[7:]}],
            "produced_at": ctx["produced_at"],
        })
    return records
