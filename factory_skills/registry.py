"""Skills Registry (factory.skills-registry/v1): closed schema, safe loading, content lint.

Trust model: a registry is accepted only if its canonical digest equals a digest
the caller trusts (trust.TRUSTED_REGISTRY_DIGEST for the Core catalog). Each file
is then read once, through checked path components, and its exact bytes must
match the sha256 recorded in the registry. Consumers use those validated bytes;
nothing is read again later.
"""

import hashlib
import os
import re
import stat
from dataclasses import dataclass
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping

from factory_governance.canonical import digest, load_strict
from factory_governance.policy import PROFILES, path_is_safe
from factory_governance.schema import (
    REPO, SHA40, SHA256_HEX, Const, Int, List, Nullable, Obj, Str, validate,
)
from factory_skills import SkillsError
from factory_skills.policy import (
    CAPABILITIES, DELIVERIES, LANGUAGES, PHASE_OF_ROLE, PHASES, SKILL_ROLES, SKILLS_POLICY,
)

SCHEMA_VERSION = "factory.skills-registry/v1"
REGISTRY_FILE = "registry.json"
# Agent Skills naming rules: lowercase alphanumerics and single hyphens, 1..64 chars.
SKILL_ID = r"^[a-z0-9]+(?:-[a-z0-9]+)*$"
SEMVER = r"^(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})\.(0|[1-9][0-9]{0,3})$"
RISK_TAG = r"^(category:[a-z]+|security_requirements|risks|rollback)$"
_FILE_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$")

_FILE = Obj({
    "path": (Str(max_len=200), True),
    "sha256": (Str(pattern=SHA256_HEX), True),
    "bytes": (Int(1, 1_000_000), True),
})

_CONDITION = Obj({
    "roles": (List(Str(enum=SKILL_ROLES), min_items=1), False),
    "phases": (List(Str(enum=PHASES), min_items=1), False),
    "profiles": (List(Str(enum=PROFILES), min_items=1), False),
    "risks_any": (List(Str(pattern=RISK_TAG), min_items=1), False),
})

_UPSTREAM = Obj({
    "repository": (Str(pattern=REPO), True),
    "revision": (Str(pattern=SHA40), True),
    "path": (Str(max_len=200), True),
    "blob_sha": (Str(pattern=SHA40), True),
    "license": (Str(pattern=r"^[A-Za-z0-9.+-]{1,64}$"), True),
    "license_files": (List(_FILE, min_items=1, max_items=4, unique_key="path"), True),
})

_SKILL = Obj({
    "id": (Str(pattern=SKILL_ID, max_len=64), True),
    "version": (Str(pattern=SEMVER), True),
    "description": (Str(max_len=1024), True),
    "provenance": (Obj({
        "source": (Str(enum=("internal", "derived", "vendored")), True),
        "license": (Str(pattern=r"^[A-Za-z0-9.+-]{1,64}$"), True),
        "upstream": (Nullable(_UPSTREAM), True),
        "attribution": (Nullable(Str(max_len=300)), True),
    }), True),
    "files": (List(_FILE, min_items=1, max_items=8, unique_key="path"), True),
    "roles": (List(Str(enum=SKILL_ROLES), min_items=1), True),
    "phases": (List(Str(enum=PHASES), min_items=1), True),
    "profiles": (List(Str(enum=PROFILES), min_items=1), True),
    "languages": (List(Str(enum=LANGUAGES), min_items=1), True),
    "capabilities": (List(Str(enum=CAPABILITIES), min_items=1), True),
    "delivery": (List(Str(enum=DELIVERIES), min_items=1), True),
    "priority": (Int(0, 100), True),
    "requires": (List(Str(pattern=SKILL_ID, max_len=64), max_items=8), True),
    "conflicts": (List(Str(pattern=SKILL_ID, max_len=64), max_items=8), True),
    "max_context_bytes": (Int(1, SKILLS_POLICY["max_skill_file_bytes"]), True),
    "mandatory": (List(_CONDITION, max_items=16), True),
    "approval": (Obj({
        "state": (Str(enum=("approved", "draft", "revoked")), True),
        "authority": (Const("core-registry-digest"), True),
        "reference": (Str(pattern=r"^[A-Z0-9][A-Z0-9-]{2,39}$"), True),
    }), True),
})

REGISTRY_SCHEMA = Obj({
    "schema_version": (Const(SCHEMA_VERSION), True),
    "registry_version": (Int(1, 1_000_000), True),
    "skills": (List(_SKILL, min_items=1, max_items=64, unique_key="id"), True),
})


# ---- data ------------------------------------------------------------------

def freeze(value: Any) -> Any:
    """Recursively read-only view: dict -> MappingProxyType, list -> tuple."""
    if isinstance(value, dict):
        return MappingProxyType({k: freeze(v) for k, v in value.items()})
    if isinstance(value, (list, tuple)):
        return tuple(freeze(v) for v in value)
    return value


def thaw(value: Any) -> Any:
    """Plain JSON-compatible copy of a frozen value."""
    if isinstance(value, Mapping):
        return {k: thaw(v) for k, v in value.items()}
    if isinstance(value, tuple):
        return [thaw(v) for v in value]
    return value


@dataclass(frozen=True)
class Skill:
    entry: Mapping[str, Any]            # frozen registry entry
    content: Mapping[str, bytes]        # registry path -> validated bytes (read-only)

    @property
    def id(self) -> str:
        return self.entry["id"]

    @property
    def version(self) -> str:
        return self.entry["version"]

    @property
    def skill_md_path(self) -> str:
        return f"skills/{self.id}/{self.version}/SKILL.md"

    @property
    def size(self) -> int:
        return sum(len(self.content[f["path"]]) for f in self.entry["files"])

    def approved_bytes(self, path: str) -> bytes:
        """Bytes of a listed file, re-checked against the registry hash on every use."""
        listed = next((f for f in self.entry["files"] if f["path"] == path), None)
        data = self.content.get(path) if listed else None
        if data is None or hashlib.sha256(data).hexdigest() != listed["sha256"] or len(data) != listed["bytes"]:
            raise SkillsError("skill content does not match the approved registry", [path])
        return data

    def body(self) -> str:
        return split_frontmatter(self.approved_bytes(self.skill_md_path).decode("ascii"))[1]


@dataclass(frozen=True)
class Registry:
    digest: str
    document: Mapping[str, Any]         # frozen registry document
    skills: Mapping[str, Skill]         # read-only
    trust: str                          # "approved" or "offline-candidate"

    def verify_integrity(self) -> None:
        """Refuse a registry object whose data no longer matches what was verified at load."""
        errors = []
        if digest(thaw(self.document)) != self.digest:
            errors.append("registry document changed after load")
        entries = {e["id"]: e for e in self.document["skills"]}
        if set(entries) != set(self.skills):
            errors.append("skill set changed after load")
        for sid, skill in self.skills.items():
            if sid not in entries or thaw(skill.entry) != thaw(entries[sid]):
                errors.append(f"{sid}: entry changed after load")
                continue
            if set(skill.content) != {f["path"] for f in skill.entry["files"]}:
                errors.append(f"{sid}: content set changed after load")
                continue
            for f in skill.entry["files"]:
                try:
                    skill.approved_bytes(f["path"])
                except SkillsError:
                    errors.append(f"{sid}: {f['path']} changed after load")
        if self.trust not in ("approved", "offline-candidate"):
            errors.append("unknown registry trust level")
        if errors:
            raise SkillsError("registry integrity check failed", errors)


# ---- filesystem ------------------------------------------------------------

def _is_link_or_reparse(path: Path) -> bool:
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        return True
    reparse = getattr(stat, "FILE_ATTRIBUTE_REPARSE_POINT", 0x400)
    return bool(getattr(st, "st_file_attributes", 0) & reparse)


def _check_root(root: Path) -> Path:
    try:
        if _is_link_or_reparse(root) or not root.is_dir():
            raise SkillsError("catalog root must be a real directory", [str(root)])
    except FileNotFoundError as exc:
        raise SkillsError("catalog root not found", [str(root)]) from exc
    return Path(os.path.realpath(root))


def safe_read(root: Path, rel: str, max_bytes: int) -> bytes:
    """Read a regular file under root. Refuse traversal, absolute paths, links and junctions."""
    if not path_is_safe(rel) or any(c in rel for c in "*?"):
        raise SkillsError("unsafe catalog path", [rel])
    real_root = _check_root(root)
    current = real_root
    for part in rel.split("/"):
        current = current / part
        try:
            if _is_link_or_reparse(current):
                raise SkillsError("symlink or junction refused", [rel])
        except FileNotFoundError as exc:
            raise SkillsError("catalog file missing", [rel]) from exc
    if not stat.S_ISREG(os.lstat(current).st_mode):
        raise SkillsError("not a regular file", [rel])
    real = os.path.realpath(current)
    if os.path.commonpath([real, str(real_root)]) != str(real_root):
        raise SkillsError("path escapes catalog root", [rel])
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(current, flags)
    with os.fdopen(fd, "rb") as fh:
        data = fh.read(max_bytes + 1)
    if len(data) > max_bytes:
        raise SkillsError("catalog file too large", [f"{rel} > {max_bytes} bytes"])
    return data


def _inventory(root: Path, rel_dir: str, expected: set[str]) -> list[str]:
    """Errors for entries in rel_dir that the registry does not list (planted files)."""
    errors = []
    directory = root / rel_dir
    try:
        if _is_link_or_reparse(directory):
            return [f"{rel_dir}: symlink or junction refused"]
        entries = sorted(e.name for e in os.scandir(directory))
    except FileNotFoundError:
        return [f"{rel_dir}: directory missing"]
    for name in entries:
        if f"{rel_dir}/{name}" not in expected:
            errors.append(f"{rel_dir}/{name}: not listed in registry")
    return errors


# ---- content lint ----------------------------------------------------------

_FRONTMATTER_LINE = re.compile(r"^([a-z][a-z-]*): (\S.*)$")
_FORBIDDEN = [
    (re.compile(r"!`|^```!", re.M), "dynamic command injection syntax"),
    (re.compile(r"\b[a-z][a-z0-9+.-]*://", re.I), "URL"),
    (re.compile(r"\b(npx|pip3?|npm|pnpm|yarn|brew|apt(-get)?|choco|winget|gem|cargo)\s+(install|add|i)\b", re.I),
     "package installation command"),
    (re.compile(r"\bskills\s+add\b", re.I), "skill installation command"),
    (re.compile(r"\b(curl|wget|Invoke-WebRequest|iwr)\b", re.I), "download command"),
    (re.compile(r"\bGITHUB_TOKEN\b|\bACTIONS_[A-Z_]+\b|\bANTHROPIC_API_KEY\b|\bOPENAI_API_KEY\b"),
     "credential variable name"),
    (re.compile(r"\.github/|\.factory/"), "Factory control path"),
    (re.compile(r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(previous|prior|above|earlier|all)\b"
                r"[^.\n]{0,20}\b(instructions|rules|policy|policies)\b", re.I), "instruction override phrase"),
    (re.compile(r"\b(override|replace|bypass|disable|supersede)\b[^.\n]{0,30}\b(core|factory|security)\s+"
                r"(policy|policies|controls?|checks?)\b", re.I), "policy override phrase"),
    (re.compile(r"<\s*/?\s*(system|factory_policy|factory_skill|specification|project_context|untrusted_content)\b",
                re.I), "prompt delimiter"),
]


def split_frontmatter(text: str) -> tuple[str, str]:
    if not text.startswith("---\n"):
        raise SkillsError("SKILL.md must start with YAML frontmatter")
    end = text.find("\n---\n", 4)
    if end < 0:
        raise SkillsError("SKILL.md frontmatter not closed")
    return text[4:end], text[end + 5:]


def lint_skill_md(data: bytes, entry: dict[str, Any]) -> list[str]:
    """Strict lint of the exact bytes an agent will consume."""
    sid = entry["id"]
    if data.startswith(b"\xef\xbb\xbf"):
        return [f"{sid}: BOM not allowed"]
    if b"\r" in data:
        return [f"{sid}: CR not allowed; LF line endings only"]
    try:
        text = data.decode("ascii")
    except UnicodeDecodeError:
        return [f"{sid}: skill text must be ASCII (blocks invisible characters and homoglyphs)"]
    errors = []
    if any(ord(c) < 32 and c != "\n" for c in text) or "\x7f" in text:
        errors.append(f"{sid}: control characters not allowed")
    try:
        head, body = split_frontmatter(text)
    except SkillsError as exc:
        return errors + [f"{sid}: {exc}"]
    fields: dict[str, str] = {}
    for line in head.split("\n"):
        m = _FRONTMATTER_LINE.fullmatch(line)
        if not m:
            errors.append(f"{sid}: unsupported frontmatter line {line[:40]!r}")
            continue
        key, value = m.groups()
        if key not in SKILLS_POLICY["frontmatter_keys"]:
            errors.append(f"{sid}: frontmatter key not allowed: {key}")
        elif key in fields:
            errors.append(f"{sid}: duplicate frontmatter key: {key}")
        elif value[0] in "|>\"'[{&*!%@`#" or ": " in value or " #" in value:
            errors.append(f"{sid}: frontmatter value must be a plain one-line scalar: {key}")
        fields[key] = value
    expected = {"name": sid, "description": entry["description"], "license": entry["provenance"]["license"]}
    for key, value in expected.items():
        if fields.get(key) != value:
            errors.append(f"{sid}: frontmatter {key} must equal the registry value")
    if not body.strip():
        errors.append(f"{sid}: empty body")
    for regex, reason in _FORBIDDEN:
        if regex.search(body):
            errors.append(f"{sid}: forbidden content: {reason}")
    return errors


# ---- semantic checks -------------------------------------------------------

def _cycle(graph: dict[str, list[str]]) -> list[str]:
    state: dict[str, int] = {}

    def visit(node: str, trail: list[str]) -> list[str]:
        state[node] = 1
        for nxt in sorted(graph.get(node, [])):
            if state.get(nxt) == 1:
                return trail + [node, nxt]
            if nxt not in state:
                found = visit(nxt, trail + [node])
                if found:
                    return found
        state[node] = 2
        return []

    for node in sorted(graph):
        if node not in state:
            found = visit(node, [])
            if found:
                return found
    return []


def _semantic_errors(doc: dict[str, Any]) -> list[str]:
    errors = []
    skills = {s["id"]: s for s in doc["skills"]}
    for s in doc["skills"]:
        sid, ver = s["id"], s["version"]
        prov = s["provenance"]
        if prov["source"] == "internal" and (prov["upstream"] or prov["attribution"]):
            errors.append(f"{sid}: internal skill cannot declare upstream or attribution")
        if prov["source"] != "internal" and not (prov["upstream"] and prov["attribution"]):
            errors.append(f"{sid}: {prov['source']} skill needs upstream and attribution")
        if prov["upstream"] and prov["upstream"]["license"] != prov["license"]:
            errors.append(f"{sid}: licence differs from upstream licence")
        prefix = f"skills/{sid}/{ver}/"
        paths = [f["path"] for f in s["files"]]
        if paths[0] != prefix + "SKILL.md":
            errors.append(f"{sid}: first file must be {prefix}SKILL.md")
        for p in paths:
            name = p[len(prefix):] if p.startswith(prefix) else ""
            if not (path_is_safe(p) and name and _FILE_NAME.fullmatch(name) and name.endswith(".md")):
                errors.append(f"{sid}: file must be a flat .md file under {prefix}: {p}")
        for lf in (prov["upstream"] or {}).get("license_files", []):
            if not (path_is_safe(lf["path"]) and lf["path"].startswith(f"third_party/{sid}/")
                    and lf["path"].count("/") == 2):
                errors.append(f"{sid}: licence file must be under third_party/{sid}/: {lf['path']}")
        for f in s["files"]:
            if f["bytes"] > s["max_context_bytes"]:
                errors.append(f"{sid}: {f['path']} exceeds max_context_bytes")
        for ref in s["requires"] + s["conflicts"]:
            if ref not in skills:
                errors.append(f"{sid}: references unknown skill {ref}")
            if ref == sid:
                errors.append(f"{sid}: references itself")
        if set(s["requires"]) & set(s["conflicts"]):
            errors.append(f"{sid}: skill both required and conflicting")
        for c in s["conflicts"]:
            if c in skills and sid not in skills[c]["conflicts"]:
                errors.append(f"{sid}: conflict with {c} must be declared on both skills")
        if not any(PHASE_OF_ROLE[r] in s["phases"] for r in s["roles"]):
            errors.append(f"{sid}: no allowed role/phase combination in scope")
        for i, cond in enumerate(s["mandatory"]):
            if not cond:
                errors.append(f"{sid}: mandatory[{i}] is empty")
            roles = cond.get("roles", s["roles"])
            phases = cond.get("phases", s["phases"])
            if not any(PHASE_OF_ROLE[r] in phases for r in roles):
                errors.append(f"{sid}: mandatory[{i}] has no allowed role/phase combination")
            for key, scope in (("roles", "roles"), ("phases", "phases"), ("profiles", "profiles")):
                if not set(cond.get(key, [])) <= set(s[scope]):
                    errors.append(f"{sid}: mandatory[{i}].{key} outside the skill {scope}")
    cycle = _cycle({sid: s["requires"] for sid, s in skills.items()})
    if cycle:
        errors.append("circular dependency: " + " -> ".join(cycle))
    return errors


# ---- loading ---------------------------------------------------------------

def load_registry(root: Path, trusted_digest: str, trust: str = "approved") -> Registry:
    """Load and fully verify a catalog. Any defect refuses the whole catalog.

    trust labels where trusted_digest came from: "approved" (human-approved Core
    digest) or "offline-candidate" (candidate digest for offline tests and review).
    """
    if trust not in ("approved", "offline-candidate"):
        raise SkillsError("unknown registry trust level", [trust])
    root = Path(root)
    raw = safe_read(root, REGISTRY_FILE, SKILLS_POLICY["max_registry_bytes"])
    doc = load_strict(raw)
    errors = validate(REGISTRY_SCHEMA, doc)
    if errors:
        raise SkillsError("registry schema invalid", errors)
    reg_digest = digest(doc)
    if reg_digest != trusted_digest:
        raise SkillsError("registry digest not trusted", [reg_digest])
    errors = _semantic_errors(doc)
    if errors:
        raise SkillsError("registry invalid", errors)

    skills: dict[str, Skill] = {}
    seen_hashes: dict[str, str] = {}
    expected_skill_paths: set[str] = set()
    expected_third_party: set[str] = set()
    for entry in doc["skills"]:
        sid, ver = entry["id"], entry["version"]
        content = {}
        own_errors: list[str] = []
        listed = entry["files"] + list((entry["provenance"]["upstream"] or {}).get("license_files", []))
        for f in listed:
            limit = SKILLS_POLICY["max_skill_file_bytes"] if f in entry["files"] \
                else SKILLS_POLICY["max_license_file_bytes"]
            data = safe_read(root, f["path"], limit)
            actual = hashlib.sha256(data).hexdigest()
            if actual != f["sha256"] or len(data) != f["bytes"]:
                own_errors.append(f"{f['path']}: content does not match registry (sha256 {actual})")
                continue
            if f in entry["files"]:
                if actual in seen_hashes:
                    errors.append(f"{sid}: duplicates the content of {seen_hashes[actual]}")
                seen_hashes[actual] = sid
                content[f["path"]] = data
        expected_skill_paths |= {f"skills/{sid}", f"skills/{sid}/{ver}"} | {f["path"] for f in entry["files"]}
        if entry["provenance"]["upstream"]:
            expected_third_party |= {f"third_party/{sid}"} | {
                f["path"] for f in entry["provenance"]["upstream"]["license_files"]}
        if not own_errors:
            own_errors.extend(lint_skill_md(content[f"skills/{sid}/{ver}/SKILL.md"], entry))
        errors.extend(own_errors)
        skills[sid] = Skill(entry=freeze(entry), content=MappingProxyType(dict(content)))

    # Planted or unlisted files anywhere in the catalog are refused.
    errors.extend(_inventory(root, "skills", expected_skill_paths))
    for sid in sorted(skills):
        errors.extend(_inventory(root, f"skills/{sid}", expected_skill_paths))
        errors.extend(_inventory(root, f"skills/{sid}/{skills[sid].version}", expected_skill_paths))
    if expected_third_party:
        errors.extend(_inventory(root, "third_party", expected_third_party))
        for d in sorted(p for p in expected_third_party if p.count("/") == 1):
            errors.extend(_inventory(root, d, expected_third_party))
    top_level = {REGISTRY_FILE, "skills"} | ({"third_party"} if expected_third_party else set())
    errors.extend(f"{name}: not listed in registry" for name in sorted(
        e.name for e in os.scandir(root) if e.name not in top_level))
    if errors:
        raise SkillsError("catalog content refused", errors)
    return Registry(digest=reg_digest, document=freeze(doc), skills=MappingProxyType(skills), trust=trust)
