"""Ledger snapshots read their blobs with one git fetch instead of one REST call per blob.

Hosted simulation run 47574173874: per-blob REST reads of a 102-file ledger exhausted the
job token's hourly REST budget (HTTP 403, x-ratelimit-resource core, 5000/5000) after
about 60 stage jobs, and the final scheduler pass of the batch failed.
"""
import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from factory_state import store


def git(directory, *args, data=None):
    return subprocess.run(["git", "-C", str(directory), *args], input=data, capture_output=True,
                          check=True).stdout


class LocalLedgerAPI:
    """REST subset served from a real local git repository, counting blob reads."""

    def __init__(self, directory):
        self.directory, self._token, self.repository = directory, "test-token", "example/ledger"
        self.blob_reads = 0

    def request(self, method, path, body=None):
        import base64
        if path == "git/ref/heads/factory-state":
            return 200, {"object": {"sha": git(self.directory, "rev-parse", "factory-state").decode().strip()}}
        if path.startswith("git/commits/"):
            tree = git(self.directory, "rev-parse", path.rsplit("/", 1)[1] + "^{tree}").decode().strip()
            return 200, {"tree": {"sha": tree}}
        if path.startswith("git/trees/"):
            sha = path.split("/")[2].split("?")[0]
            rows = []
            for line in git(self.directory, "ls-tree", "-r", sha).decode().splitlines():
                meta, name = line.split("\t", 1)
                mode, kind, blob = meta.split()
                rows.append({"path": name, "mode": mode, "type": kind, "sha": blob})
            return 200, {"tree": rows, "truncated": False}
        if path.startswith("git/blobs/"):
            self.blob_reads += 1
            data = git(self.directory, "cat-file", "blob", path.rsplit("/", 1)[1])
            return 200, {"content": base64.b64encode(data).decode()}
        return 404, None


class LedgerGitReadTests(unittest.TestCase):
    def ledger(self, count):
        directory = Path(tempfile.mkdtemp())
        git(directory, "init", "-q")
        files = {f"tasks/T-{n}/task.json": f'{{"n":{n}}}\n'.encode() for n in range(count)}
        for name, data in files.items():
            (directory / name).parent.mkdir(parents=True, exist_ok=True)
            (directory / name).write_bytes(data)
        git(directory, "add", "-A")
        git(directory, "-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "state")
        git(directory, "branch", "factory-state")
        return directory, files

    def test_a_large_ledger_is_read_with_one_git_fetch(self):
        directory, files = self.ledger(30)
        api = LocalLedgerAPI(directory)
        with mock.patch.object(store, "GIT_REMOTE", str(directory)):
            snapshot = store.GitHubRefStore(api).snapshot()
        self.assertEqual(snapshot.files, files)
        self.assertEqual(api.blob_reads, 0)

    def test_the_rest_path_remains_the_fallback(self):
        directory, files = self.ledger(30)
        api = LocalLedgerAPI(directory)
        with mock.patch.object(store, "GIT_REMOTE", str(directory / "missing")):
            snapshot = store.GitHubRefStore(api).snapshot()
        self.assertEqual(snapshot.files, files)
        self.assertEqual(api.blob_reads, 30)

    def test_a_small_ledger_keeps_the_rest_reads(self):
        directory, files = self.ledger(5)
        api = LocalLedgerAPI(directory)
        with mock.patch.object(store, "GIT_REMOTE", str(directory)):
            snapshot = store.GitHubRefStore(api).snapshot()
        self.assertEqual(snapshot.files, files)
        self.assertEqual(api.blob_reads, 5)

    def test_a_blob_that_does_not_match_its_object_id_is_not_accepted(self):
        self.assertEqual(store._blob_sha(b"hello\n"), "ce013625030ba8dba906f756967f9e9ca394464a")
        self.assertNotEqual(store._blob_sha(b"hello!\n"), "ce013625030ba8dba906f756967f9e9ca394464a")


if __name__ == "__main__":
    unittest.main()
