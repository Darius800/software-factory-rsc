"""Authorized, bounded source context for the isolated Developer (FIX-19).

Only source bytes from the pinned base or the verified preceding candidate
are eligible. Independent tests, protected paths, credential files and
out-of-scope blobs never become model context. No filesystem reads or tools.
"""
import re

from factory_governance.canonical import canonical_bytes
from factory_governance.policy import CORE_POLICY, path_is_safe, path_matches, protected_match
from factory_pipeline import StageFailure, changeset, pipeline

MAX_CONTEXT_FILES = 128
MAX_CONTEXT_BYTES = changeset.MAX_TOTAL_BYTES
MAX_PROMPT_BYTES = 2 * MAX_CONTEXT_BYTES
SHA = re.compile(r"[0-9a-f]{40}\Z")
SOURCE_SUFFIXES = frozenset({
    ".py", ".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx", ".mts", ".cts",
    ".java", ".php", ".json", ".xml", ".toml", ".yaml", ".yml", ".gradle",
    ".kts", ".css", ".html", ".sql", ".md", ".txt", ".lua", ".luau",
})
PRIVATE_COMPONENT = re.compile(
    r"(?i)(?:^|[_.-])(?:secrets?|credentials?|private[-_]?keys?|passwords?|"
    r"keystore|id_rsa|id_ed25519|service[-_]?account)(?:[_.-]|$)"
)
SECRET_LITERAL = re.compile(
    rb"""(?ix)\b(?:[a-z0-9_]*(?:password|passwd|api[_-]?key|access[_-]?token|"""
    rb"""client[_-]?secret|auth[_-]?token|private[_-]?key|credential|secret|token))"""
    rb"""["']?\s*[:=]\s*["'][^"'\r\n]+["']"""
)
ADDITIONAL_SECRET = (
    SECRET_LITERAL,
    re.compile(rb"(?i)\bBearer\s+[A-Za-z0-9._~+/\-=]{16,}"),
    re.compile(rb"(?i)https?://[^/\s:@]+:[^/\s@]+@"),
    re.compile(rb"-----BEGIN [A-Z0-9 -]*PRIVATE KEY-----"),
)


def _fail(code, message):
    # Fixed diagnostics: no path, source, credential, or provider output.
    raise StageFailure(code, "rejected", message)


def _concrete(path):
    return isinstance(path, str) and path_is_safe(path) and not any(c in path for c in "*?")


def _test(path, tester_paths):
    lower = path.casefold()
    parts = lower.split("/")
    name = parts[-1]
    return (lower in tester_paths or changeset.is_test_path(path)
            or changeset.is_test_path(lower)
            or any(p in {"tests", "test", "spec", "specs", "__tests__", "__mocks__",
                         "fixtures", "testdata", "test_data"} for p in parts[:-1])
            or name == "conftest.py" or name.startswith(("test_", "test.", "spec_"))
            or (name.endswith((".java", ".php")) and
                (name.startswith("test") or name.endswith(("test.java", "test.php")))))


def _excluded(path, tester_paths, protected):
    lower = path.casefold()
    parts = lower.split("/")
    return (_test(path, tester_paths)
            or any(protected_match(pattern, path) for pattern in protected)
            or any(p.startswith(".") or p in {"node_modules", "vendor", "__pycache__"}
                   or PRIVATE_COMPONENT.search(p) for p in parts)
            or not any(lower.endswith(suffix) for suffix in SOURCE_SUFFIXES))


def _secret(data, credential):
    if (credential and credential.encode("utf-8") in data
            or any(pattern.search(data) for pattern, _ in changeset.SECRET_PATTERNS)
            or any(pattern.search(data) for pattern in ADDITIONAL_SECRET)):
        _fail("developer_context_secret", "Developer context contains potential credential material")


CONFIG_SECRET = re.compile(
    rb"(?im)^[ \t]*[a-z0-9_.-]*(?:password|passwd|api[-_]?key|access[-_]?token|"
    rb"client[-_]?secret|auth[-_]?token|private[-_]?key|credential|secret|token)"
    rb"[ \t]*[:=][ \t]*\S"
)
XML_SECRET = re.compile(
    rb"(?is)<(?:password|passwd|api[-_]?key|access[-_]?token|client[-_]?secret|"
    rb"auth[-_]?token|private[-_]?key|credential|secret|token)\s*>[^<\s][^<]*</"
)


def _source(data, credential, path=""):
    if not isinstance(data, bytes) or len(data) > changeset.MAX_FILE_BYTES or b"\x00" in data:
        _fail("developer_context_source", "Developer source is not bounded UTF-8 text")
    try:
        text = data.decode("utf-8", "strict")
    except UnicodeError:
        _fail("developer_context_source", "Developer source is not bounded UTF-8 text")
    _secret(data, credential)
    if path.casefold().endswith((".yaml", ".yml", ".toml", ".json", ".xml")) and (
            CONFIG_SECRET.search(data) or XML_SECRET.search(data)):
        _fail("developer_context_secret", "Developer context contains potential credential material")
    return text


def _changeset_valid(ctx, change, role, tester_paths=frozenset()):
    try:
        errors = changeset.validate(change, role=role, base_sha=ctx.spec["base_sha"],
                                     write_scope=ctx.spec["scope"]["write"],
                                     protected=ctx.project["protected_paths"],
                                     tester_paths=set(tester_paths))
    except (TypeError, ValueError, KeyError, UnicodeError, AttributeError):
        _fail("developer_context_provenance", "Developer prerequisite changeset is invalid")
    if errors:
        _fail("developer_context_provenance", "Developer prerequisite changeset is invalid")


def _candidate(ctx, task, tests_change, tester_paths):
    """Rebuild the exact evaluated tree; never read mutable branches or workspaces."""
    if task.state not in ("RED_VERIFIED", "REWORK_REQUIRED"):
        _fail("developer_context_provenance", "Developer context requires an eligible durable state")
    _changeset_valid(ctx, tests_change, "tester")
    tests_tree = changeset.apply(ctx.base_tree, tests_change)
    try:
        timestamp = pipeline._timestamp(ctx, task)
        tests_sha = changeset.commit_sha(changeset.tree_sha(tests_tree), ctx.spec["base_sha"],
                                        f"test({ctx.spec['spec_id']}): independent tests", timestamp)
        if tests_sha != task.tests_sha:
            _fail("developer_context_provenance", "Developer tests snapshot differs from durable identity")
        if task.state == "RED_VERIFIED":
            if task.candidate_sha is not None or task.rework_count != 0:
                _fail("developer_context_provenance", "Initial Developer task has unexpected candidate")
            return dict(ctx.base_tree), {}
        if (not isinstance(task.candidate_sha, str) or not SHA.fullmatch(task.candidate_sha)
                or type(task.rework_count) is not int or task.rework_count < 1):
            _fail("developer_context_provenance", "Rework candidate identity is missing")
        node = pipeline._artifact(ctx, f"candidate_{task.candidate_sha}.json")
        if (not isinstance(node, dict) or set(node) != {"parent", "attempt", "changeset"}
                or type(node["attempt"]) is not int or node["attempt"] != task.rework_count
                or not isinstance(node["parent"], str) or not SHA.fullmatch(node["parent"])):
            _fail("developer_context_provenance", "Rework candidate artifact is malformed")
        previous = node["changeset"]
        _changeset_valid(ctx, previous, "developer", tester_paths)
        # Cloud Developer responses only support complete file writes. An
        # unexpected historical deletion cannot be faithfully represented.
        if previous["deletes"]:
            _fail("developer_context_provenance", "Rework candidate contains unsupported deletions")
        candidate = changeset.apply(tests_tree, previous)
        message = f"feat({ctx.spec['spec_id']}): {ctx.spec['title']} (attempt {node['attempt']})"
        if changeset.commit_sha(changeset.tree_sha(candidate), node["parent"], message,
                                timestamp) != task.candidate_sha:
            _fail("developer_context_provenance", "Rework snapshot differs from durable candidate")
        return changeset.apply(ctx.base_tree, previous), {
            row["path"]: row["content"] for row in previous["files"]}
    except StageFailure:
        raise
    except Exception:
        _fail("developer_context_provenance", "Developer durable snapshot cannot be reconstructed")


def build_context(ctx, task, tests_change, credential):
    """Return concrete write paths, filtered source maps, and prior writes."""
    if not isinstance(ctx.base_tree, dict) or any(not _concrete(path) for path in ctx.base_tree):
        _fail("developer_context_path", "Developer snapshot contains an unsafe path")
    _changeset_valid(ctx, tests_change, "tester")
    test_paths = {path.casefold() for path in changeset.changed_paths(tests_change)}
    tree, prior = _candidate(ctx, task, tests_change, test_paths)
    scope = ctx.spec["scope"]
    writes, reads = scope["write"], scope["read"]
    protected = set(ctx.project["protected_paths"]) | set(CORE_POLICY["protected_paths"])
    explicit = {path for path in writes if _concrete(path)}
    pool = set(tree) | explicit
    if any(not _concrete(path) for path in pool):
        _fail("developer_context_path", "Developer snapshot contains an unsafe path")
    aliases = {}
    for path in pool:
        aliases.setdefault(path.casefold(), set()).add(path)
    write_paths, implementation, dependencies = [], {}, {}
    total = 0
    for path in sorted(pool):
        writable = any(path_matches(pattern, path) for pattern in writes)
        readable = any(path_matches(pattern, path) for pattern in reads)
        if not (writable or readable):
            continue
        if _test(path, test_paths):
            continue
        if _excluded(path, test_paths, protected):
            if writable and path in explicit:
                _fail("developer_context_path", "Developer write path is not eligible source context")
            continue
        if len(aliases[path.casefold()]) != 1:
            _fail("developer_context_path", "Developer source has a case-colliding path")
        if writable:
            write_paths.append(path)
        if path not in tree:
            continue
        data = tree[path]
        source = _source(data, credential, path)
        total += len(data)
        target = implementation if writable else dependencies
        target[path] = source
        if (len(implementation) + len(dependencies) > MAX_CONTEXT_FILES
                or total > MAX_CONTEXT_BYTES):
            _fail("developer_context_limit", "Developer source context exceeds its bounded budget")
    if (not write_paths or len(write_paths) > changeset.MAX_FILES
            or not set(prior) <= set(write_paths)):
        _fail("developer_context_path", "Developer implementation path inventory is invalid")
    return write_paths, implementation, dependencies, prior


def checked_prompt(data, credential):
    """Also check the specification and other input strings; never log them."""
    def scan(value):
        if isinstance(value, str):
            _secret(value.encode("utf-8"), credential)
        elif isinstance(value, dict):
            for key, item in value.items():
                scan(key)
                scan(item)
        elif isinstance(value, (list, tuple)):
            for item in value:
                scan(item)
    try:
        scan(data)
        payload = canonical_bytes(data)
    except StageFailure:
        raise
    except Exception:
        _fail("developer_context_source", "Developer prompt is not canonical UTF-8")
    if len(payload) > MAX_PROMPT_BYTES:
        _fail("developer_context_limit", "Developer prompt exceeds its bounded budget")
    return payload.decode("utf-8")


def complete_files(returned, write_paths, prior, credential):
    """Compose full-source rework writes over prior writes, not over tests."""
    if (not isinstance(returned, dict) or not returned
            or not set(returned) <= set(write_paths)
            or any(not isinstance(value, str) for value in returned.values())):
        raise StageFailure("developer_schema", "invalid", "Developer returned unauthorized or invalid source files")
    merged = {**prior, **returned}
    for path, text in merged.items():
        try:
            raw = text.encode("utf-8")
            _source(raw, credential, path)
        except UnicodeError:
            raise StageFailure("developer_schema", "invalid", "Developer returned invalid UTF-8") from None
        except StageFailure as exc:
            raise StageFailure(exc.diagnostic["code"], "invalid", "Developer returned unsafe source") from None
    return merged
