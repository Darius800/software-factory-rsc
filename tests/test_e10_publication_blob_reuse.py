"""E10: publish only novel blob bytes from a verified base tree."""
import base64
from datetime import datetime
import unittest
from unittest.mock import patch

from factory_pipeline import PipelineError, changeset, publisher


class GitData:
    """In-memory Git Data API. Existing blobs come from the verified base."""
    def __init__(self, base):
        self.blobs = {changeset.blob_sha(data): data for data in base.values()}
        self.uploaded = []
        self.trees = []
        self.commits = []
        self.wrong_tree = False
        self.wrong_blob = False
        self.wrong_commit = False

    def request(self, method, path, body=None):
        assert method == "POST", (method, path)
        if path == "git/blobs":
            data = base64.b64decode(body["content"], validate=True)
            sha = changeset.blob_sha(data)
            self.uploaded.append(sha)
            # A redundant upload is a regression, not a harmless request.
            assert sha not in self.blobs, "attempt to re-upload an existing blob"
            self.blobs[sha] = data
            return 201, {"sha": "0" * 40 if self.wrong_blob else sha}
        if path == "git/trees":
            tree = {entry["path"]: self.blobs[entry["sha"]] for entry in body["tree"]}
            assert all(e["mode"] == "100644" and e["type"] == "blob" for e in body["tree"])
            sha = changeset.tree_sha(tree)
            self.trees.append(sha)
            return 201, {"sha": "0" * 40 if self.wrong_tree else sha}
        if path == "git/commits":
            timestamp = int(datetime.fromisoformat(body["author"]["date"].replace("Z", "+00:00")).timestamp())
            assert body["author"] == body["committer"]
            sha = changeset.commit_sha(body["tree"], body["parents"][0], body["message"], timestamp)
            self.commits.append(sha)
            return 201, {"sha": "0" * 40 if self.wrong_commit else sha}
        raise AssertionError(path)


STAMP = 1765036800
IDENTITY = {"name": changeset.AUTHOR[0], "email": changeset.AUTHOR[1], "date": "2025-12-06T16:00:00Z"}
# Derive the timestamp from exactly the date supplied to GitHub.
STAMP = int(datetime.fromisoformat(IDENTITY["date"].replace("Z", "+00:00")).timestamp())


def item(tree, parent, message):
    return {"tree": tree, "parent": parent, "message": message,
            "sha": changeset.commit_sha(changeset.tree_sha(tree), parent, message, STAMP)}


class PublicationBlobReuseTests(unittest.TestCase):
    def test_large_base_tests_implementation_rework_and_deletion(self):
        base = {f"assets/{n:05d}.txt": str(n).encode() for n in range(6001)}
        tests = {**base, "tests/test_new.py": b"new independent tests"}
        first = item(tests, "a" * 40, "tests")
        candidate = {**tests, "src/new.py": b"new implementation", "assets/copy.txt": base["assets/00000.txt"]}
        del candidate["assets/00001.txt"]
        second = item(candidate, first["sha"], "implementation")
        rework = {**candidate, "src/new.py": b"reworked implementation", "src/reused.py": b"new implementation"}
        third = item(rework, second["sha"], "rework")
        api = GitData(base)
        publisher._write_chain(api, [first, second, third], IDENTITY, base)
        self.assertEqual(api.uploaded, [changeset.blob_sha(x) for x in (
            b"new independent tests", b"new implementation", b"reworked implementation")])
        self.assertEqual(api.trees, [changeset.tree_sha(x) for x in (tests, candidate, rework)])
        self.assertEqual(api.commits, [x["sha"] for x in (first, second, third)])

    def test_existing_base_content_reused_without_blob_post(self):
        base = {"a.txt": b"same bytes"}
        candidate = {"b.txt": b"same bytes"}
        api = GitData(base)
        record = item(candidate, "a" * 40, "rename")
        publisher._write_chain(api, [record], IDENTITY, base)
        self.assertEqual(api.uploaded, [])
        self.assertEqual(api.commits, [record["sha"]])

    def test_remote_blob_tree_and_commit_mismatches_fail_closed(self):
        base = {"a.txt": b"base"}
        record = item({**base, "b.txt": b"new"}, "a" * 40, "test")
        for fault in ("wrong_blob", "wrong_tree", "wrong_commit"):
            with self.subTest(fault=fault):
                api = GitData(base)
                setattr(api, fault, True)
                with self.assertRaises(PipelineError):
                    publisher._write_chain(api, [record], IDENTITY, base)
                if fault != "wrong_commit":
                    self.assertEqual(api.commits, [])

    def test_refused_blob_post_stops_publication(self):
        base = {"a.txt": b"base"}
        record = item({**base, "b.txt": b"new"}, "a" * 40, "test")
        for status in (403, 422, 429):
            with self.subTest(status=status):
                api = GitData(base)
                with patch.object(api, "request", return_value=(status, {})) as request:
                    with self.assertRaises(PipelineError):
                        publisher._write_chain(api, [record], IDENTITY, base)
                    self.assertEqual(request.call_count, 1)
                    self.assertEqual(request.call_args.args[:2], ("POST", "git/blobs"))
