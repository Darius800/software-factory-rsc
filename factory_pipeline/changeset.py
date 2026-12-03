"""Structured changesets (factory.changeset/v1), validation, application and git hashing.

A changeset carries complete file contents with their sha256. Validation is
done by trusted code on the bytes that will be committed:
  exact safe paths, mode 100644 only (no symlinks, no executables), size and
  count limits, strict UTF-8 without NUL, sha256 match, secret patterns,
  syntax of Python/JSON files, authorized write scope, Core-protected paths,
  role separation (the developer cannot touch the tester's files and the
  tester writes only test files).

Commits are built deterministically (fixed author, committer and timestamp
taken from the authorization), so the publication job can rebuild exactly the
commit that was evaluated and compare SHAs.
"""

import ast
import hashlib
import json
import re
from typing import Any

from factory_governance.canonical import canonical_bytes
from factory_governance.policy import check_changed_paths, path_is_safe, protected_match
from factory_pipeline import PipelineError
from factory_state.store import MAX_FILE

SCHEMA_VERSION = "factory.changeset/v1"
MAX_FILES = 20
MAX_FILE_BYTES = 256 * 1024
MAX_TOTAL_BYTES = 1024 * 1024
TEST_PATH = re.compile(r"(^|/)(tests?|__tests__|spec)/|(^|/)test_[^/]+\.py$|_test\.(py|go)$|\.(test|spec)\.[jt]sx?$"
                       r"|(^|/)src/test/|Test\.(java|php)$")
SECRET_PATTERNS = [
    (re.compile(rb"-----BEGIN [A-Z ]*PRIVATE KEY-----"), "private key"),
    (re.compile(rb"\bAKIA[0-9A-Z]{16}\b"), "AWS access key id"),
    (re.compile(rb"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "GitHub token"),
    (re.compile(rb"\bgithub_pat_[A-Za-z0-9_]{60,}\b"), "GitHub fine-grained token"),
    (re.compile(rb"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "Slack token"),
    (re.compile(rb"\bsk-[A-Za-z0-9_-]{32,}\b"), "API secret key"),
    (re.compile(rb"\bsk-ant-[A-Za-z0-9_-]{20,}\b"), "Anthropic key"),
]
AUTHOR = ("Software Factory", "factory@invalid")


def is_test_path(path: str) -> bool:
    return bool(TEST_PATH.search(path))


def validate(cs: Any, *, role: str, base_sha: str, write_scope: list[str], protected: list[str],
             tester_paths: set[str] = frozenset()) -> list[str]:
    if not isinstance(cs, dict) or set(cs) != {"schema_version", "role", "base_sha", "files", "deletes"}:
        return ["changeset: fields must be exactly schema_version, role, base_sha, files, deletes"]
    errors = []
    if cs["schema_version"] != SCHEMA_VERSION:
        errors.append("changeset: unknown schema_version")
    if cs["role"] != role or role not in ("tester", "developer"):
        errors.append("changeset: role mismatch")
    if cs["base_sha"] != base_sha:
        errors.append("changeset: built on another base")
    files, deletes = cs["files"], cs["deletes"]
    if not isinstance(files, list) or not isinstance(deletes, list):
        return errors + ["changeset: files and deletes must be lists"]
    if not files and not deletes:
        errors.append("changeset: empty")
    if len(files) + len(deletes) > MAX_FILES:
        errors.append(f"changeset: more than {MAX_FILES} paths")
    paths, total = [], 0
    for i, f in enumerate(files):
        where = f"files[{i}]"
        if not isinstance(f, dict) or set(f) != {"path", "mode", "sha256", "content"}:
            errors.append(f"{where}: fields must be exactly path, mode, sha256, content")
            continue
        path = f["path"]
        if not isinstance(path, str) or not path_is_safe(path) or any(c in path for c in "*?"):
            errors.append(f"{where}: unsafe path {path!r}")
            continue
        paths.append(path)
        if f["mode"] != "100644":
            errors.append(f"{path}: only regular non-executable files (mode 100644) are allowed")
        if not isinstance(f["content"], str):
            errors.append(f"{path}: content must be text")
            continue
        data = f["content"].encode("utf-8", "surrogatepass")
        try:
            data.decode("utf-8")
        except UnicodeDecodeError:
            errors.append(f"{path}: invalid UTF-8")
            continue
        if b"\x00" in data:
            errors.append(f"{path}: NUL byte")
        total += len(data)
        if len(data) > MAX_FILE_BYTES:
            errors.append(f"{path}: larger than {MAX_FILE_BYTES} bytes")
        if f["sha256"] != hashlib.sha256(data).hexdigest():
            errors.append(f"{path}: sha256 does not match content")
        for regex, label in SECRET_PATTERNS:
            if regex.search(data):
                errors.append(f"{path}: looks like a secret ({label})")
        errors.extend(_syntax(path, f["content"]))
    for d in deletes:
        if not isinstance(d, str) or not path_is_safe(d):
            errors.append(f"deletes: unsafe path {d!r}")
        else:
            paths.append(d)
    if total > MAX_TOTAL_BYTES:
        errors.append(f"changeset: more than {MAX_TOTAL_BYTES} bytes")
    lowered = [p.casefold() for p in paths]
    if len(set(lowered)) != len(lowered):
        errors.append("changeset: duplicate or case-colliding paths")
    errors.extend(check_changed_paths([p for p in paths if path_is_safe(p)], write_scope, protected))
    for p in paths:
        if role == "tester" and not is_test_path(p):
            errors.append(f"{p}: the tester may only write test files")
        if role == "developer" and (is_test_path(p) or p.casefold() in {t.casefold() for t in tester_paths}):
            errors.append(f"{p}: the developer may not modify independent tests")
    if not errors and len(canonical_bytes({"status": "received", "response": cs}) + b"\n") > MAX_FILE:
        errors.append("changeset: durable inference receipt exceeds the state-file limit")
    return errors


def _syntax(path: str, text: str) -> list[str]:
    if path.endswith(".py"):
        try:
            ast.parse(text, filename=path)
        except SyntaxError as exc:
            return [f"{path}: Python syntax error line {exc.lineno}"]
    if path.endswith(".json"):
        try:
            json.loads(text)
        except ValueError:
            return [f"{path}: invalid JSON"]
    return []


def make(role: str, base_sha: str, files: dict[str, str], deletes: list[str] = ()) -> dict:
    return {"schema_version": SCHEMA_VERSION, "role": role, "base_sha": base_sha,
            "files": [{"path": p, "mode": "100644", "sha256": hashlib.sha256(t.encode()).hexdigest(), "content": t}
                      for p, t in sorted(files.items())], "deletes": sorted(deletes)}


def apply(tree: dict[str, bytes], cs: dict) -> dict[str, bytes]:
    out = dict(tree)
    for d in cs["deletes"]:
        out.pop(d, None)
    for f in cs["files"]:
        out[f["path"]] = f["content"].encode("utf-8")
    return out


def changed_paths(cs: dict) -> list[str]:
    return sorted([f["path"] for f in cs["files"]] + list(cs["deletes"]))


# ---- deterministic git objects ---------------------------------------------------

def _obj(kind: str, body: bytes) -> str:
    return hashlib.sha1(kind.encode() + b" " + str(len(body)).encode() + b"\0" + body).hexdigest()


def blob_sha(data: bytes) -> str:
    return _obj("blob", data)


def tree_sha(files: dict[str, bytes], modes: dict[str, str] | None = None) -> str:
    """Git tree id of a nested tree (files only, mode 100644 unless given)."""
    modes = modes or {}
    root: dict[str, Any] = {}
    for path, data in files.items():
        node = root
        parts = path.split("/")
        for part in parts[:-1]:
            node = node.setdefault(part, {})
        node[parts[-1]] = (modes.get(path, "100644"), blob_sha(data))

    def build(node: dict) -> str:
        entries = []
        for name, val in node.items():
            if isinstance(val, dict):
                entries.append(("40000", name, build(val), name + "/"))
            else:
                entries.append((val[0], name, val[1], name))
        entries.sort(key=lambda e: e[3].encode())
        body = b"".join(m.encode() + b" " + n.encode() + b"\0" + bytes.fromhex(s) for m, n, s, _ in entries)
        return _obj("tree", body)
    return build(root)


def commit_sha(tree: str, parent: str, message: str, timestamp: int) -> str:
    who = f"{AUTHOR[0]} <{AUTHOR[1]}> {timestamp} +0000"
    body = f"tree {tree}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n{message}".encode()
    return _obj("commit", body)


def protected_hits(paths: list[str], protected: list[str]) -> list[str]:
    return [p for p in paths if any(protected_match(q, p) for q in protected)]
