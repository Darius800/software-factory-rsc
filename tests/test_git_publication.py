"""Real Git object and lease tests, entirely local; no providers or Sandbox repo."""
import os
import subprocess
import tempfile
import unittest
from pathlib import Path
from factory_pipeline import PipelineError, changeset
from factory_pipeline.git_publication import GitPublication

STAMP = 1765036800


def record(tree, parent, message):
    return {"tree": tree, "parent": parent, "message": message,
            "sha": changeset.commit_sha(changeset.tree_sha(tree), parent, message, STAMP)}


class GitPublicationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.remote = Path(self.temp.name) / "remote.git"
        self.git("init", "--bare", "--object-format=sha1", str(self.remote), bare=False)
        self.base = {f"src/{i:04d}.txt": str(i).encode() for i in range(6001)}
        with GitPublication(str(self.remote), protocol="file") as pub:
            # Seed the base as a parentless commit in the actual remote object db.
            pub.git("read-tree", "--empty")
            rows = []
            # Use one batch fast-import to avoid 6001 subprocess launches.
            data = [b"commit refs/heads/main\n", b"committer Test <test@invalid> 1765036800 +0000\n", b"data 4\nbase\n"]
            for path, raw in self.base.items():
                data += [f"M 100644 inline {path}\ndata {len(raw)}\n".encode(), raw, b"\n"]
            data += [b"\ndone\n"]
            pub.git("fast-import", "--quiet", data=b"".join(data))
            self.sha = pub.git("rev-parse", "refs/heads/main").decode()
            pub.git("push", str(self.remote), "refs/heads/main:refs/heads/main", network=True)
        self.assertEqual(self.git("rev-parse", "main^{tree}"), changeset.tree_sha(self.base))

    def git(self, *args, bare=True):
        return subprocess.check_output(["git", *(["--git-dir", str(self.remote)] if bare else []), *args],
                                       stderr=subprocess.DEVNULL).decode().strip()

    def plan(self):
        tests = {**self.base, "tests/test_new.py": b"tests"}
        first = record(tests, self.sha, "tests exact")
        tree = {**tests, "src/new.py": b"implementation", "src/copied.txt": self.base["src/0000.txt"]}
        del tree["src/0001.txt"]
        second = record(tree, first["sha"], "implementation exact")
        return first, second

    def test_exact_chain_and_fast_forward(self):
        first, second = self.plan()
        with GitPublication(str(self.remote), protocol="file") as pub:
            self.assertEqual(pub.prepare(self.sha, self.base, [first], STAMP), first["sha"])
            pub.push("factory/task-1", None, first["sha"])
        with GitPublication(str(self.remote), protocol="file") as pub:
            self.assertEqual(pub.prepare(self.sha, self.base, [first, second], STAMP), second["sha"])
            pub.push("factory/task-1", first["sha"], second["sha"])
        self.assertEqual(self.git("rev-parse", "factory/task-1"), second["sha"])
        self.assertEqual(self.git("rev-parse", "factory/task-1^{tree}"), changeset.tree_sha(second["tree"]))
        self.assertEqual(self.git("rev-parse", "main"), self.sha)

    def test_changed_lease_never_overwrites(self):
        first, second = self.plan()
        with GitPublication(str(self.remote), protocol="file") as pub:
            pub.prepare(self.sha, self.base, [first, second], STAMP)
            pub.push("factory/task-2", None, first["sha"])
            with self.assertRaises(PipelineError):
                pub.push("factory/task-2", None, second["sha"])
        self.assertEqual(self.git("rev-parse", "factory/task-2"), first["sha"])

    def test_mismatch_refused_before_push(self):
        first, second = self.plan()
        with GitPublication(str(self.remote), protocol="file") as pub:
            with self.assertRaisesRegex(PipelineError, "base tree"):
                pub.prepare(self.sha, {**self.base, "fake.txt": b"x"}, [first], STAMP)
        with GitPublication(str(self.remote), protocol="file") as pub:
            with self.assertRaisesRegex(PipelineError, "commit differs"):
                pub.prepare(self.sha, self.base, [{**first, "sha": "0" * 40}], STAMP)
        with self.assertRaises(subprocess.CalledProcessError):
            self.git("rev-parse", "refs/heads/factory/task-3")

    def test_main_and_non_fast_forward_refused(self):
        first, second = self.plan()
        with GitPublication(str(self.remote), protocol="file") as pub:
            pub.prepare(self.sha, self.base, [first, second], STAMP)
            with self.assertRaises(PipelineError):
                pub.push("main", self.sha, first["sha"])
            pub.push("factory/task-4", None, second["sha"])
            with self.assertRaises(PipelineError):
                pub.push("factory/task-4", second["sha"], first["sha"])
        self.assertEqual(self.git("rev-parse", "main"), self.sha)
