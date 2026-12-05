"""Compare-and-swap stores over a git ref.

Interface:
    snapshot() -> Snapshot(head, files)           files: path -> bytes
    commit(expected_head, changes, message) -> new head
        changes: path -> bytes (write) or None (delete). Raises ConflictError if
        the ref no longer points at expected_head (or exists when expected None).

GitRefStore: a local repository through git plumbing; ``git update-ref REF NEW OLD``
is atomic and checks OLD, so it is a real CAS (used by tests and by trusted jobs
that work on a local clone before pushing).
GitHubRefStore: the GitHub Git Data API. Creating the ref fails if it exists;
updating it with ``force: false`` fails unless the new commit descends from the
current head. Because every new commit has the read head as its only parent, a
concurrent writer's commit is never a descendant of ours: one of them is refused.
"""

import hashlib
import io
import json
import os
import re
import subprocess
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from factory_governance.policy import path_is_safe
from factory_state import ConflictError, StateError

MAX_FILE = 1024 * 1024
_SHA = re.compile(r"^[0-9a-f]{40}$")


@dataclass(frozen=True)
class Snapshot:
    head: str | None
    files: dict[str, bytes]


def _check_changes(changes: dict[str, bytes | None]) -> None:
    for path, data in changes.items():
        if not path_is_safe(path) or any(c in path for c in "*?"):
            raise StateError("unsafe state path", [repr(path)])
        if data is not None and len(data) > MAX_FILE:
            raise StateError("state file too large", [path])


class GitRefStore:
    def __init__(self, repo: Path, ref: str = "refs/heads/factory-state",
                 author: str = "Software Factory <factory@invalid>"):
        self.repo, self.ref = Path(repo), ref
        name, email = re.fullmatch(r"(.+) <(.+)>", author).groups()
        self.env = {**{k: v for k, v in os.environ.items() if k in ("PATH", "SYSTEMROOT", "HOME", "USERPROFILE", "TEMP", "TMP")},
                    "GIT_AUTHOR_NAME": name, "GIT_AUTHOR_EMAIL": email, "GIT_COMMITTER_NAME": name,
                    "GIT_COMMITTER_EMAIL": email, "GIT_TERMINAL_PROMPT": "0"}

    def _run(self, *args: str, input: bytes | None = None) -> subprocess.CompletedProcess:
        try:
            return subprocess.run(["git", "-C", str(self.repo), *args], input=input, capture_output=True,
                                  env=self.env, timeout=60)
        except subprocess.TimeoutExpired as exc:
            raise StateError("git timed out", [args[0]]) from exc

    def _git(self, *args: str, input: bytes | None = None) -> bytes:
        proc = self._run(*args, input=input)
        if proc.returncode != 0:
            raise StateError("git failed", [args[0], proc.stderr.decode("utf-8", "replace")[-300:]])
        return proc.stdout

    def snapshot(self) -> Snapshot:
        out = self._run("rev-parse", "--verify", "--quiet", self.ref)
        if out.returncode == 1 and not out.stderr:
            return Snapshot(None, {})
        if out.returncode:
            raise StateError("cannot resolve local state ref", [out.stderr.decode("utf-8", "replace")[-300:]])
        head = out.stdout.decode().strip()
        if not _SHA.fullmatch(head) or self._git("cat-file", "-t", head).strip() != b"commit":
            raise StateError("invalid local state ref")
        entries = []
        listing = self._git("ls-tree", "-r", "-z", "--full-tree", head)
        for entry in filter(None, listing.split(b"\0")):
            meta, path = entry.split(b"\t", 1)
            mode, kind, sha = meta.split()
            if kind != b"blob" or mode != b"100644" or not _SHA.fullmatch(sha.decode()):
                raise StateError("unexpected entry in state tree", [path.decode()])
            entries.append((path.decode(), sha))
        files = {}
        if entries:
            output = io.BytesIO(self._git("cat-file", "--batch", input=b"\n".join(sha for _, sha in entries) + b"\n"))
            for path, sha in entries:
                header = output.readline(128).split()
                if len(header) != 3 or header[:2] != [sha, b"blob"] or not header[2].isdigit():
                    raise StateError("invalid Git batch blob header", [path])
                size = int(header[2])
                if size > MAX_FILE:
                    raise StateError("state file too large", [path])
                data = output.read(size)
                if len(data) != size or output.read(1) != b"\n":
                    raise StateError("invalid Git batch blob length", [path])
                files[path] = data
            if output.read(1):
                raise StateError("unexpected Git batch output")
        return Snapshot(head, files)

    def commit(self, expected_head: str | None, changes: dict[str, bytes | None], message: str) -> str:
        _check_changes(changes)
        current = self.snapshot()
        if current.head != expected_head:
            raise ConflictError("state ref moved", [f"expected {expected_head}, found {current.head}"])
        files = dict(current.files)
        for path, data in changes.items():
            if data is None:
                files.pop(path, None)
            else:
                files[path] = data
        tree = self._write_tree(files)
        args = ["commit-tree", tree, "-m", message] + (["-p", expected_head] if expected_head else [])
        new = self._git(*args).decode().strip()
        old = expected_head or "0" * 40
        proc = self._run("-c", "core.filesRefLockTimeout=5000", "update-ref", self.ref, new, old)
        if proc.returncode != 0:
            detail = proc.stderr.decode("utf-8", "replace")[-300:]
            if self.snapshot().head != expected_head:
                raise ConflictError("state ref moved during commit", [detail])
            raise StateError("git ref update failed", [detail])
        return new

    def _write_tree(self, files: dict[str, bytes]) -> str:
        # Build nested trees bottom-up with mktree.
        dirs: dict[str, list[tuple[str, str, str]]] = {"": []}
        for path in sorted(files):
            blob = self._write_blob(files[path])
            parent, _, name = path.rpartition("/")
            dirs.setdefault(parent, []).append(("100644", "blob", f"{blob}\t{name}"))
            while parent:
                dirs.setdefault(parent, [])
                parent = parent.rpartition("/")[0]
        shas: dict[str, str] = {}
        for d in sorted(dirs, key=lambda x: -x.count("/") if x else 1):
            entries = list(dirs[d])
            for sub, sha in shas.items():
                if sub.rpartition("/")[0] == d and sub:
                    entries.append(("040000", "tree", f"{sha}\t{sub.rpartition('/')[2]}"))
            body = "".join(f"{m} {k} {rest}\0" for m, k, rest in entries).encode()
            shas[d] = self._git("mktree", "-z", input=body).decode().strip()
        return shas[""]

    def _write_blob(self, data: bytes) -> str:
        """Write or safely reuse a blob when concurrent Windows Git writers collide."""
        header = f"blob {len(data)}\0".encode()
        expected = hashlib.sha1(header + data).hexdigest()
        for attempt in range(5):
            proc = self._run("hash-object", "-w", "--stdin", input=data)
            if proc.returncode == 0:
                actual = proc.stdout.decode().strip()
                if actual == expected:
                    return actual
                raise StateError("git returned an unexpected blob id")
            existing = self._run("cat-file", "blob", expected)
            if existing.returncode == 0 and existing.stdout == data:
                return expected
            if attempt < 4:
                time.sleep(0.01 * (attempt + 1))
        raise StateError("git failed", ["hash-object", proc.stderr.decode("utf-8", "replace")[-300:]])


class GitHubAPI:
    """Minimal REST client. Token is held in memory only and never logged."""

    def __init__(self, token: str, repository: str, api: str = "https://api.github.com"):
        if not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository):
            raise StateError("bad repository", [repository])
        self._token, self.repository, self.api = token, repository, api

    def request(self, method: str, path: str, body: Any = None) -> tuple[int, Any]:
        url = f"{self.api}/repos/{self.repository}/{path.lstrip('/')}" if not path.startswith("/") else self.api + path
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(url, data=data, method=method, headers={
            "Authorization": f"Bearer {self._token}", "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28", "User-Agent": "software-factory/1",
            **({"Content-Type": "application/json"} if data else {})})
        safe_read = method == "GET"
        for attempt in range(3):
            try:
                with urllib.request.build_opener(_NoRedirect()).open(req, timeout=30) as resp:
                    raw = resp.read(10 * 1024 * 1024)
                    if safe_read and resp.status in (408, 429, 500, 502, 503, 504) and attempt < 2:
                        time.sleep(0.05 * (2 ** attempt))
                        continue
                    return resp.status, json.loads(raw) if raw else None
            except urllib.error.HTTPError as exc:
                if safe_read and exc.code in (408, 429, 500, 502, 503, 504) and attempt < 2:
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                raw = exc.read(65536)
                try:
                    return exc.code, json.loads(raw) if raw else None
                except ValueError:
                    return exc.code, None
            except (urllib.error.URLError, OSError) as exc:
                if safe_read and attempt < 2:
                    time.sleep(0.05 * (2 ** attempt))
                    continue
                if safe_read:
                    raise StateError("GitHub GET failed after bounded retries", [type(exc).__name__]) from exc
                raise StateError("GitHub API write outcome unknown; request was not retried",
                                 [method, type(exc).__name__]) from exc
        raise StateError("GitHub GET retry loop exhausted")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


# Above this many unread blobs, a snapshot reads them with one git fetch of the state
# commit instead of one REST call per blob. Hosted simulation run 47574173874: per-blob
# reads exhausted the job token's hourly REST budget (HTTP 403, core 5000/5000) after
# about 60 stage jobs on a 102-file ledger. The REST path stays the fallback.
GIT_BLOB_THRESHOLD = 20
GIT_REMOTE = "https://github.com/{repository}"


def _blob_sha(data: bytes) -> str:
    return hashlib.sha1(b"blob %d\0" % len(data) + data).hexdigest()


class GitHubRefStore:
    def __init__(self, api: Any, ref: str = "refs/heads/factory-state"):
        if not ref.startswith("refs/heads/"):
            raise StateError("state ref must be a branch", [ref])
        self.api, self.ref = api, ref
        self._snapshot = Snapshot(None, {})
        self._blobs: dict[str, bytes] = {}

    def _ok(self, status: int, data: Any, what: str) -> Any:
        if status >= 300:
            raise StateError(f"GitHub API {what} failed", [f"HTTP {status}"])
        return data

    def snapshot(self) -> Snapshot:
        status, data = self.api.request("GET", f"git/ref/{self.ref[5:]}")
        if status == 404:
            return Snapshot(None, {})
        head = self._ok(status, data, "get ref")["object"]["sha"]
        if head == self._snapshot.head:
            return Snapshot(head, dict(self._snapshot.files))
        commit = self._ok(*self.api.request("GET", f"git/commits/{head}"), "get commit")
        tree = self._ok(*self.api.request("GET", f"git/trees/{commit['tree']['sha']}?recursive=1"), "get tree")
        if tree.get("truncated"):
            raise StateError("state tree truncated; refuse partial read")
        wanted = [e["sha"] for e in tree["tree"] if e["type"] == "blob" and e["sha"] not in self._blobs]
        if len(wanted) >= GIT_BLOB_THRESHOLD:
            self._blobs.update(self._git_blobs(head, wanted))
        files = {}
        for e in tree["tree"]:
            if e["type"] == "tree":
                continue
            if e["type"] != "blob" or e["mode"] != "100644":
                raise StateError("unexpected entry in state tree", [e["path"]])
            sha = e["sha"]
            if sha not in self._blobs:
                import base64
                blob = self._ok(*self.api.request("GET", f"git/blobs/{sha}"), "get blob")
                self._blobs[sha] = base64.b64decode(blob["content"])
            files[e["path"]] = self._blobs[sha]
        self._snapshot = Snapshot(head, dict(files))
        return Snapshot(head, files)


    def _git_blobs(self, head: str, wanted: list[str]) -> dict[str, bytes]:
        """Blobs of the state commit through one git fetch; each verified by its object ID.
        Any failure returns what was verified so far, and the REST path reads the rest."""
        import base64
        import tempfile
        token, repository = getattr(self.api, "_token", None), getattr(self.api, "repository", "")
        if (not isinstance(token, str) or not token or not re.fullmatch(r"[0-9a-f]{40}", head)
                or not re.fullmatch(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+", repository)):
            return {}
        auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        env = {"PATH": os.environ.get("PATH", ""), "GIT_TERMINAL_PROMPT": "0", "HOME": tempfile.gettempdir()}
        found: dict[str, bytes] = {}
        try:
            with tempfile.TemporaryDirectory() as directory:
                def git(*args, data=None):
                    result = subprocess.run(["git", "-C", directory, *args], input=data, capture_output=True,
                                            env=env, timeout=300)
                    if result.returncode:
                        raise OSError("git failed")
                    return result.stdout
                git("init", "-q")
                git("-c", f"http.extraheader=AUTHORIZATION: basic {auth}", "fetch", "-q", "--depth", "1",
                    GIT_REMOTE.format(repository=repository), head)
                batch = git("cat-file", "--batch", data="".join(f"{sha}\n" for sha in wanted).encode())
            offset = 0
            while offset < len(batch):
                end = batch.index(b"\n", offset)
                header = batch[offset:end].decode().split()
                if len(header) != 3:                        # "<sha> missing"
                    offset = end + 1
                    continue
                sha, kind, size = header[0], header[1], int(header[2])
                data = batch[end + 1:end + 1 + size]
                offset = end + 1 + size + 1
                if kind == "blob" and sha in wanted and _blob_sha(data) == sha:
                    found[sha] = data
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
            return found
        return found
    def commit(self, expected_head: str | None, changes: dict[str, bytes | None], message: str) -> str:
        import base64
        _check_changes(changes)
        current = self.snapshot()
        if current.head != expected_head:
            raise ConflictError("state ref moved", [f"expected {expected_head}, found {current.head}"])
        entries = []
        for path, data in sorted(changes.items()):
            if data is None:
                if path in current.files:
                    entries.append({"path": path, "mode": "100644", "type": "blob", "sha": None})
                continue
            blob = self._ok(*self.api.request("POST", "git/blobs", {
                "content": base64.b64encode(data).decode(), "encoding": "base64"}), "create blob")
            entries.append({"path": path, "mode": "100644", "type": "blob", "sha": blob["sha"]})
        base_tree = None
        if expected_head:
            base_tree = self._ok(*self.api.request("GET", f"git/commits/{expected_head}"), "get commit")["tree"]["sha"]
        tree = self._ok(*self.api.request("POST", "git/trees", {
            "tree": entries, **({"base_tree": base_tree} if base_tree else {})}), "create tree")
        new = self._ok(*self.api.request("POST", "git/commits", {
            "message": message, "tree": tree["sha"], "parents": [expected_head] if expected_head else []}),
            "create commit")["sha"]
        if expected_head is None:
            status, _ = self.api.request("POST", "git/refs", {"ref": self.ref, "sha": new})
            if status == 422:
                raise ConflictError("state ref created concurrently")
        else:
            status, _ = self.api.request("PATCH", f"git/refs/{self.ref[5:]}", {"sha": new, "force": False})
            if status == 422:
                raise ConflictError("state ref moved during commit (non fast-forward refused)")
        if status >= 300:
            raise StateError("GitHub API ref update failed", [f"HTTP {status}"])
        return new
