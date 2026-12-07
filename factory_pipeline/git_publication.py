"""Trusted, exact-object Git publication. Never checks out candidate code."""
from __future__ import annotations

import base64
import os
import re
import subprocess
import tempfile
from pathlib import Path

from factory_pipeline import PipelineError, changeset

_SHA = re.compile(r"[0-9a-f]{40}")
_REPO = re.compile(r"[A-Za-z0-9][A-Za-z0-9-]{0,38}/(?!\.{1,2}$)[A-Za-z0-9_.-]{1,100}")
_BRANCH = re.compile(r"factory/[a-z0-9][a-z0-9-]*")


class GitPublication:
    """Temporary bare object database, no working tree or inherited credentials.

    `remote` and `protocol` are private transport configuration; the production
    factory constructs them from its authenticated API, never from a task.
    """
    def __init__(self, remote: str, *, token: str | None = None, protocol: str = "https"):
        if protocol not in ("https", "file") or (protocol == "https" and not token):
            raise PipelineError("invalid publication transport")
        self.remote, self.token, self.protocol = remote, token, protocol
        self.tmp = tempfile.TemporaryDirectory(prefix="factory-git-publish-")
        self.root = Path(self.tmp.name)
        self.db = self.root / "objects.git"
        self.env = {"PATH": os.defpath, "HOME": str(self.root), "LANG": "C",
                    "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
                    "GIT_TERMINAL_PROMPT": "0", "GIT_NO_REPLACE_OBJECTS": "1",
                    "GIT_ALLOW_PROTOCOL": protocol, "GIT_INDEX_FILE": str(self.root / "index"),
                    "GIT_CONFIG_COUNT": "4", "GIT_CONFIG_KEY_0": "core.hooksPath",
                    "GIT_CONFIG_VALUE_0": os.devnull, "GIT_CONFIG_KEY_1": "credential.helper",
                    "GIT_CONFIG_VALUE_1": "", "GIT_CONFIG_KEY_2": "http.followRedirects",
                    "GIT_CONFIG_VALUE_2": "false", "GIT_CONFIG_KEY_3": "http.sslVerify",
                    "GIT_CONFIG_VALUE_3": "true"}
        # Git for Windows needs the system directory when running local tests.
        if os.name == "nt" and os.environ.get("SYSTEMROOT"):
            self.env["SYSTEMROOT"] = os.environ["SYSTEMROOT"]
            self.env["PATH"] = os.environ["PATH"]

    def __enter__(self):
        try:
            self.git("init", "--bare", "--object-format=sha1", "--template=", str(self.db), bare=False)
        except BaseException:
            self.tmp.cleanup()
            raise
        return self

    def __exit__(self, *_):
        self.tmp.cleanup()

    def git(self, *args, data=None, network=False, bare=True):
        env = self.env.copy()
        if network and self.protocol == "https":
            # Authentication is present only for fetch/push. No token in argv,
            # repository config, remote URL, candidate tree or diagnostics.
            env.update(GIT_CONFIG_COUNT="5", GIT_CONFIG_KEY_4="http.https://github.com/.extraHeader",
                       GIT_CONFIG_VALUE_4="AUTHORIZATION: basic " + base64.b64encode(
                           f"x-access-token:{self.token}".encode()).decode())
        argv = ["git", *(["--git-dir", str(self.db)] if bare else []), *args]
        try:
            result = subprocess.run(argv, cwd=self.root, env=env, input=data,
                                    capture_output=True, timeout=600, check=False)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise PipelineError("Git publication operation unconfirmed", [args[0], type(exc).__name__]) from None
        if result.returncode:
            # Do not log stderr: remote error text can be sensitive/untrusted.
            raise PipelineError("Git publication operation refused", [args[0], str(result.returncode)])
        return result.stdout.strip()

    def prepare(self, base_sha, base_tree, chain, timestamp):
        if not isinstance(base_sha, str) or not _SHA.fullmatch(base_sha):
            raise PipelineError("invalid publication base")
        self.git("fetch", "--no-tags", "--no-recurse-submodules", "--depth=1", self.remote, base_sha, network=True)
        if self.git("rev-parse", "FETCH_HEAD").decode() != base_sha:
            raise PipelineError("Git base differs from evaluated base")
        if self.git("rev-parse", "FETCH_HEAD^{tree}").decode() != changeset.tree_sha(base_tree):
            raise PipelineError("Git base tree differs from evaluated tree")
        self.git("read-tree", base_sha)
        previous, parent = base_tree, base_sha
        blobs = {changeset.blob_sha(raw) for raw in base_tree.values()}
        name, email = changeset.AUTHOR
        who = f"{name} <{email}> {timestamp} +0000"
        for item in chain:
            tree = item["tree"]
            if item["parent"] != parent:
                raise PipelineError("Git candidate chain parent mismatch")
            records = []
            for path in sorted(previous.keys() - tree.keys()):
                records.append(b"0 " + b"0" * 40 + b"\t" + path.encode() + b"\0")
            for path, raw in sorted(tree.items()):
                if previous.get(path) == raw:
                    continue
                sha = changeset.blob_sha(raw)
                if sha not in blobs:
                    if self.git("hash-object", "-w", "--stdin", data=raw).decode() != sha:
                        raise PipelineError("Git blob differs from evaluated bytes")
                    blobs.add(sha)
                records.append(f"100644 {sha}\t".encode() + path.encode() + b"\0")
            if records:
                self.git("update-index", "-z", "--index-info", data=b"".join(records))
            tree_sha = self.git("write-tree").decode()
            if tree_sha != changeset.tree_sha(tree):
                raise PipelineError("Git tree differs from evaluated tree")
            # Preserve exact raw commit bytes (including message newline policy).
            raw = f"tree {tree_sha}\nparent {parent}\nauthor {who}\ncommitter {who}\n\n{item['message']}".encode()
            sha = self.git("hash-object", "-t", "commit", "-w", "--stdin", data=raw).decode()
            if sha != item["sha"]:
                raise PipelineError("Git commit differs from evaluated commit")
            previous, parent = tree, sha
        return parent

    def push(self, branch, expected, candidate):
        if not isinstance(branch, str) or not _BRANCH.fullmatch(branch) or not _SHA.fullmatch(candidate):
            raise PipelineError("invalid candidate publication ref")
        if expected is not None:
            if not _SHA.fullmatch(expected):
                raise PipelineError("invalid expected publication head")
            # The lease alone would allow a non-fast-forward; require ancestry too.
            self.git("merge-base", "--is-ancestor", expected, candidate)
        ref = f"refs/heads/{branch}"
        self.git("push", "--porcelain", "--no-verify", f"--force-with-lease={ref}:{expected or ''}",
                 self.remote, f"{candidate}:{ref}", network=True)


def for_api(api):
    if not _REPO.fullmatch(api.repository) or not isinstance(api._token, str) or not api._token:
        raise PipelineError("invalid authenticated Git publication context")
    return GitPublication(f"https://github.com/{api.repository}.git", token=api._token)
