"""Tests for factory_state.

GitRefStore tests use real git repositories and real concurrent processes.
GitHub API interactions (authority, provenance, GitHubRefStore) use an
in-memory fake API: those are simulated and are labelled as such; real runs
happen in the distributed pipeline.
"""

import copy
import http.client
import json
import multiprocessing
import shutil
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import Mock, patch

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))

from factory_governance import GovernanceError  # noqa: E402
from factory_governance.canonical import digest, load_strict  # noqa: E402
from factory_governance.policy import policy_digest  # noqa: E402
from factory_governance.state import GovernanceEngine  # noqa: E402
from factory_state import ConflictError, StateError  # noqa: E402
from factory_state.authority import GitHubCommentAuthority, GitHubRunProvenance, comment_body  # noqa: E402
from factory_state.ledger import DurableNonceLedger, StateBook, core_state_book, nonce_key  # noqa: E402
from factory_state.store import GitHubAPI, GitHubRefStore, GitRefStore  # noqa: E402

FIX = REPO_ROOT / "tests" / "fixtures" / "governance"
NOW = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)
CLOCK = lambda: "2026-11-27T12:00:00Z"  # noqa: E731


class GitHubTransportRetryTests(unittest.TestCase):
    class Response:
        status = 200

        def __enter__(self):
            return self

        def __exit__(self, *_):
            return None

        def read(self, _limit):
            return b'{"ok":true}'

    def test_get_retries_remote_disconnect_within_bounded_limit(self):
        opener = Mock()
        opener.open.side_effect = [http.client.RemoteDisconnected("lost"), self.Response()]
        api = GitHubAPI("test-token", "example-owner/software-factory")
        with patch("factory_state.store.urllib.request.build_opener", return_value=opener), \
                patch("factory_state.store.time.sleep"):
            self.assertEqual(api.request("GET", "rate_limit"), (200, {"ok": True}))
        self.assertEqual(opener.open.call_count, 2)

    def test_post_disconnect_is_unknown_and_never_retried(self):
        opener = Mock()
        opener.open.side_effect = http.client.RemoteDisconnected("lost")
        api = GitHubAPI("test-token", "example-owner/software-factory")
        with patch("factory_state.store.urllib.request.build_opener", return_value=opener), \
                self.assertRaisesRegex(StateError, "write outcome unknown"):
            api.request("POST", "issues/1/comments", {"body": "test"})
        self.assertEqual(opener.open.call_count, 1)
OWNER = "example-owner"
REPO = "example-owner/web-portal"


def init_repo(path: Path) -> Path:
    subprocess.run(["git", "init", "-q", "--bare", str(path)], check=True)
    return path


def race_reserve(args):
    repo, nonce, task = args
    book = StateBook(GitRefStore(Path(repo)), REPO, CLOCK)
    try:
        book.reserve(nonce, task, "sha256:" + "a" * 64)
        return "ok"
    except StateError as exc:
        return str(exc)


class GitRefStoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = init_repo(Path(self.tmp.name) / "state.git")
        self.store = GitRefStore(self.repo)

    def tearDown(self):
        self.tmp.cleanup()

    def test_roundtrip_and_cas(self):
        self.assertEqual(self.store.snapshot().head, None)
        h1 = self.store.commit(None, {"a/b/c.json": b"1", "x.json": b"2"}, "one")
        snap = self.store.snapshot()
        self.assertEqual((snap.head, snap.files), (h1, {"a/b/c.json": b"1", "x.json": b"2"}))
        h2 = self.store.commit(h1, {"x.json": None, "a/d.json": b"3"}, "two")
        self.assertEqual(self.store.snapshot().files, {"a/b/c.json": b"1", "a/d.json": b"3"})
        with self.assertRaises(ConflictError):
            self.store.commit(h1, {"y.json": b"4"}, "stale")
        with self.assertRaises(ConflictError):
            self.store.commit(None, {"y.json": b"4"}, "recreate")
        self.assertEqual(self.store.snapshot().head, h2)

    def test_unsafe_paths_refused(self):
        for bad in ("../x", "/abs", "a\\b", "a/./b", "x\n"):
            with self.subTest(bad), self.assertRaises(StateError):
                self.store.commit(None, {bad: b"1"}, "bad")

    def test_blob_write_reuses_valid_object_after_concurrent_writer_collision(self):
        data = b"same content from concurrent writers"
        original = self.store._run
        collided = False

        def competing_writer(*args, **kwargs):
            nonlocal collided
            if args == ("hash-object", "-w", "--stdin") and not collided:
                collided = True
                subprocess.run(["git", "-C", str(self.repo), "hash-object", "-w", "--stdin"],
                               input=data, capture_output=True, check=True)
                return subprocess.CompletedProcess(args, 1, b"", b"unable to write object")
            return original(*args, **kwargs)

        self.store._run = competing_writer
        blob = self.store._write_blob(data)
        self.assertTrue(collided)
        self.assertEqual(self.store._git("cat-file", "blob", blob), data)

    def test_history_is_append_only(self):
        h1 = self.store.commit(None, {"a.json": b"1"}, "one")
        h2 = self.store.commit(h1, {"a.json": b"2"}, "two")
        parents = subprocess.run(["git", "-C", str(self.repo), "rev-list", "--parents", "-n", "1", h2],
                                 capture_output=True, text=True, check=True).stdout.split()
        self.assertEqual(parents, [h2, h1])


class StateBookTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.repo = init_repo(Path(self.tmp.name) / "state.git")
        self.book = StateBook(GitRefStore(self.repo), REPO, CLOCK)

    def tearDown(self):
        self.tmp.cleanup()

    def test_nonce_survives_restart_cancel_and_retry(self):
        self.book.reserve("n" * 30, "t1", "sha256:" + "a" * 64)
        self.book.release("t1", "CANCELLED")
        fresh = StateBook(GitRefStore(self.repo), REPO, CLOCK)            # new runner, same durable ref
        with self.assertRaisesRegex(StateError, "authorization replay"):
            fresh.reserve("n" * 30, "t2", "sha256:" + "a" * 64)
        self.assertFalse(DurableNonceLedger(fresh, "t3", "sha256:" + "b" * 64).consume("n" * 30))
        self.assertIn(f"nonces/{nonce_key('n' * 30)}.json", fresh.store.snapshot().files)
        self.assertNotIn("n" * 30, json.dumps({k: v.decode() for k, v in fresh.store.snapshot().files.items()}))

    def test_one_active_task_per_repository(self):
        self.book.reserve("a" * 30, "t1", "sha256:" + "a" * 64)
        with self.assertRaisesRegex(StateError, "another task is active in this repository"):
            self.book.reserve("b" * 30, "t2", "sha256:" + "a" * 64)
        self.book.release("t1", "MERGED")
        self.book.reserve("b" * 30, "t2", "sha256:" + "a" * 64)
        with self.assertRaisesRegex(StateError, "lock not held"):
            self.book.release("t1", "MERGED")

    def test_concurrent_runners_race(self):
        args = [(str(self.repo), f"{'n' * 29}{i}", f"task{i}") for i in range(6)]
        with multiprocessing.get_context("spawn").Pool(6) as pool:
            results = pool.map(race_reserve, args)
        self.assertEqual(results.count("ok"), 1, results)
        self.assertTrue(all(r == "ok" or r.startswith("another task is active in this repository:")
                            for r in results), results)
        same = [(str(self.repo), "s" * 30, f"x{i}") for i in range(4)]
        self.book.release(self.book.active_task()["task_id"], "CANCELLED")
        with multiprocessing.get_context("spawn").Pool(4) as pool:
            results = pool.map(race_reserve, same)
        self.assertEqual(results.count("ok"), 1, results)
        self.assertTrue(all(r == "ok" or r.startswith("authorization replay:") for r in results), results)

    def test_revocation(self):
        self.book.revoke("r" * 30, OWNER, "changed my mind")
        self.assertTrue(self.book.is_revoked("r" * 30))
        with self.assertRaisesRegex(StateError, "revoked"):
            self.book.reserve("r" * 30, "t1", "sha256:" + "a" * 64)

    def test_publication_intent_serializes_revocation(self):
        nonce = "a" * 30
        binding = "sha256:" + "a" * 64
        self.book.reserve(nonce, "t1", binding)
        self.book.claim_publication(nonce, "t1", binding, "factory/t1", "b" * 40, None)
        with self.assertRaisesRegex(StateError, "publication already committed"):
            self.book.revoke(nonce, OWNER, "cancel")
        self.book.finish_publication(nonce, "t1", "factory/t1", "b" * 40)
        self.book.revoke(nonce, OWNER, "cancel after publication")
        with self.assertRaisesRegex(StateError, "lost durable authority"):
            self.book.claim_publication(nonce, "t1", binding, "factory/t1", "c" * 40, None)

    def test_task_state_cas_and_evidence_write_once(self):
        self.book.reserve("a" * 30, "t1", "sha256:" + "a" * 64)
        self.book.save_task("t1", {"state": "AUTHORIZED"}, None)
        with self.assertRaisesRegex(StateError, "task state changed concurrently"):
            self.book.save_task("t1", {"state": "TESTS_GENERATED"}, None)
        self.book.save_task("t1", {"state": "TESTS_GENERATED"}, "AUTHORIZED")
        self.assertEqual(self.book.load_task("t1")["state"], "TESTS_GENERATED")
        rec = {"kind": "red_tests", "x": 1}
        d = self.book.add_evidence("t1", rec, {"run_id": "1", "job": "execute"})
        with self.assertRaisesRegex(StateError, "evidence already recorded"):
            self.book.add_evidence("t1", rec, {"run_id": "1", "job": "execute"})
        self.assertEqual(self.book.evidence("t1")[d]["record"], rec)
        other = StateBook(GitRefStore(self.repo), "x/y", CLOCK)
        with self.assertRaisesRegex(StateError, "does not hold the repository lock"):
            other.save_task("t2", {"state": "AUTHORIZED"}, None)

    def test_audit_chain_detects_tampering(self):
        self.book.reserve("a" * 30, "t1", "sha256:" + "a" * 64)
        self.book.save_task("t1", {"state": "AUTHORIZED"}, None)
        self.assertEqual(self.book.verify_audit("t1"), [])
        self.assertEqual([e["event"] for e in self.book.audit("t1")], ["reserved", "state"])
        snap = self.book.store.snapshot()
        lines = snap.files["tasks/t1/audit.jsonl"].splitlines()
        forged = load_strict(lines[0])
        forged["data"]["authorization_digest"] = "sha256:" + "f" * 64
        lines[0] = json.dumps(forged).encode()
        self.book.store.commit(snap.head, {"tasks/t1/audit.jsonl": b"\n".join(lines) + b"\n"}, "tamper")
        self.assertIn("entry 0: hash mismatch", self.book.verify_audit("t1"))


# ---- simulated GitHub API -------------------------------------------------------

class FakeGitHub:
    """In-memory subset of the REST API with GitHub's ref semantics (simulated)."""

    def __init__(self, repository=REPO):
        import hashlib
        self.repository, self._h = repository, hashlib
        self.objects, self.refs, self.comments, self.issues, self.runs = {}, {}, {}, {}, {}
        self.jobs = {}

    def _sha(self, obj):
        return self._h.sha1(json.dumps(obj, sort_keys=True).encode()).hexdigest()

    def _ancestors(self, sha):
        seen, stack = set(), [sha]
        while stack:
            s = stack.pop()
            if s not in seen:
                seen.add(s)
                stack.extend(self.objects[s]["parents"])
        return seen

    def request(self, method, path, body=None):
        import base64
        if method == "GET" and path.startswith("issues/comments/"):
            c = self.comments.get(path.rsplit("/", 1)[1])
            return (200, copy.deepcopy(c)) if c else (404, None)
        if method == "GET" and path.startswith("issues/"):
            i = self.issues.get(int(path.split("/")[1]))
            return (200, i) if i else (404, None)
        if method == "GET" and path.endswith("/jobs?per_page=100"):
            _, _, run_id, _, attempt, _ = path.split("/")
            jobs = self.jobs.get((run_id, attempt))
            return (200, {"total_count": len(jobs), "jobs": jobs}) if jobs is not None else (404, None)
        if method == "GET" and path.startswith("actions/runs/"):
            r = self.runs.get(path.rsplit("/", 1)[1])
            return (200, r) if r else (404, None)
        if method == "GET" and path.startswith("git/ref/"):
            ref = "refs/" + path[len("git/ref/"):]
            return (200, {"object": {"sha": self.refs[ref]}}) if ref in self.refs else (404, None)
        if method == "GET" and path.startswith("git/commits/"):
            return 200, {"tree": {"sha": self.objects[path.rsplit("/", 1)[1]]["tree"]}}
        if method == "GET" and path.startswith("git/trees/"):
            tree = self.objects[path.split("/")[2].split("?")[0]]["entries"]
            return 200, {"truncated": False, "tree": [{"path": p, "type": "blob", "mode": "100644", "sha": s}
                                                       for p, s in sorted(tree.items())]}
        if method == "GET" and path.startswith("git/blobs/"):
            return 200, {"content": base64.b64encode(self.objects[path.rsplit("/", 1)[1]]["data"]).decode()}
        if method == "POST" and path == "git/blobs":
            obj = {"data": base64.b64decode(body["content"])}
            sha = self._h.sha1(obj["data"]).hexdigest()
            self.objects[sha] = obj
            return 201, {"sha": sha}
        if method == "POST" and path == "git/trees":
            entries = dict(self.objects[body["base_tree"]]["entries"]) if body.get("base_tree") else {}
            for e in body["tree"]:
                if e["sha"] is None:
                    entries.pop(e["path"], None)
                else:
                    entries[e["path"]] = e["sha"]
            obj = {"entries": entries}
            sha = self._sha(obj)
            self.objects[sha] = obj
            return 201, {"sha": sha}
        if method == "POST" and path == "git/commits":
            obj = {"tree": body["tree"], "parents": body["parents"], "message": body["message"]}
            sha = self._sha(obj)
            self.objects[sha] = obj
            return 201, {"sha": sha}
        if method == "POST" and path == "git/refs":
            if body["ref"] in self.refs:
                return 422, {"message": "Reference already exists"}
            self.refs[body["ref"]] = body["sha"]
            return 201, {}
        if method == "PATCH" and path.startswith("git/refs/"):
            ref = "refs/" + path[len("git/refs/"):]
            if not body.get("force") and self.refs[ref] not in self._ancestors(body["sha"]):
                return 422, {"message": "Update is not a fast forward"}
            self.refs[ref] = body["sha"]
            return 200, {}
        return 404, None


class GitHubRefStoreSimulatedTests(unittest.TestCase):
    def test_client_state_only_uses_core_refs(self):
        core = FakeGitHub("example-owner/software-factory")
        client = FakeGitHub("example-owner/factory-sandbox")
        book = core_state_book(core, client.repository)
        book.reserve("A" * 32, "task-1", "sha256:" + "a" * 64)
        self.assertFalse(client.refs)
        reopened = core_state_book(core, client.repository)
        with self.assertRaisesRegex(StateError, "replay"):
            reopened.reserve("A" * 32, "task-2", "sha256:" + "a" * 64)
        other = core_state_book(core, "example-owner/other-client")
        self.assertIsNone(other.active_task())
        with self.assertRaisesRegex(StateError, "separate Core"):
            core_state_book(client, client.repository)

    def test_cas_semantics(self):
        api = FakeGitHub()
        a, b = GitHubRefStore(api), GitHubRefStore(api)
        h1 = a.commit(None, {"x.json": b"1"}, "one")
        snap_b = b.snapshot()
        a.commit(h1, {"y.json": b"2"}, "two")
        with self.assertRaises(ConflictError):
            b.commit(snap_b.head, {"z.json": b"3"}, "loser")
        self.assertEqual(b.snapshot().files, {"x.json": b"1", "y.json": b"2"})
        with self.assertRaises(ConflictError):
            GitHubRefStore(FakeGitHub()).commit("0" * 40, {}, "x")

    def test_cache_rechecks_ref_and_reuses_immutable_blobs(self):
        from unittest.mock import patch
        api = FakeGitHub()
        writer, reader = GitHubRefStore(api), GitHubRefStore(api)
        first = writer.commit(None, {"x.json": b"1"}, "first")
        reader.snapshot().files["x.json"] = b"mutated caller copy"
        with patch.object(api, "request", wraps=api.request) as request:
            self.assertEqual(reader.snapshot().files["x.json"], b"1")
            self.assertEqual(request.call_count, 1)
        writer.commit(first, {"y.json": b"2"}, "second")
        with patch.object(api, "request", wraps=api.request) as request:
            self.assertEqual(reader.snapshot().files, {"x.json": b"1", "y.json": b"2"})
            self.assertEqual(sum("/blobs/" in call.args[1] for call in request.call_args_list), 1)


# ---- authority and provenance (simulated API) --------------------------------------------

def load(name, kind):
    return load_strict((FIX / name / f"{kind}.json").read_bytes())


class AuthorityTests(unittest.TestCase):
    def setUp(self):
        self.project, self.spec = load("web-portal", "project"), load("web-portal", "spec")
        self.api = FakeGitHub()
        self.auth = {
            "schema_version": "factory.authorization/v1", "authorizer": {"login": OWNER, "kind": "human"},
            "repository": REPO, "issue": 42, "base_sha": self.spec["base_sha"], "spec_id": self.spec["spec_id"],
            "spec_digest": digest(self.spec), "project_digest": digest(self.project), "policy_digest": policy_digest(),
            "nonce": "N" * 32, "issued_at": "2026-11-27T11:00:00Z", "expires_at": "2026-11-28T10:00:00Z",
            "operations": ["generate_tests", "implement", "verify", "review", "audit", "publish_branch"],
            "authority": {"mechanism": "factory-cloud-06",
                          "attestation": f"github-issue-comment:{REPO}#42/1001"},
        }
        self.api.issues[42] = {"state": "open"}
        self.api.comments["1001"] = {
            "issue_url": f"https://api.github.com/repos/{REPO}/issues/42", "user": {"login": OWNER, "type": "User"},
            "author_association": "OWNER", "performed_via_github_app": None, "created_at": "2026-11-27T11:00:00Z",
            "updated_at": "2026-11-27T11:00:00Z", "body": comment_body(self.auth)}
        self.tmp = tempfile.TemporaryDirectory()
        self.book = StateBook(GitRefStore(init_repo(Path(self.tmp.name) / "s.git")), REPO, CLOCK)
        self.verifier = GitHubCommentAuthority(self.api, OWNER, self.book)

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_owner_comment_authenticates_and_governance_dispatch_becomes_possible(self):
        self.assertTrue(self.verifier.verify(self.auth).authenticated)
        engine = GovernanceEngine(self.project, self.spec, self.verifier, None,
                                  DurableNonceLedger(self.book, "GUI-0042-1", digest(self.auth)))
        task = engine.authorize(engine.mark_spec_validated(engine.new_task()), self.auth, NOW)
        self.assertTrue(task.authorization.executable)
        self.assertTrue(task.agent_dispatch_allowed)          # simulated authority + real durable ledger
        self.assertEqual(self.book.active_task()["task_id"], "GUI-0042-1")
        engine2 = GovernanceEngine(self.project, self.spec, self.verifier, None,
                                   DurableNonceLedger(self.book, "GUI-0042-2", digest(self.auth)))
        with self.assertRaisesRegex(GovernanceError, "authorization replay"):
            engine2.authorize(engine2.mark_spec_validated(engine2.new_task()), self.auth, NOW)

    def test_refusals(self):
        def mutate_comment(**kw):
            return lambda: self.api.comments["1001"].update(kw)
        cases = {
            "other author": (mutate_comment(user={"login": "mallory", "type": "User"}), "not the owner"),
            "bot": (mutate_comment(user={"login": OWNER, "type": "Bot"}), "not the owner"),
            "app": (mutate_comment(performed_via_github_app={"slug": "x"}), "not written directly"),
            "collaborator": (mutate_comment(author_association="COLLABORATOR"), "not written directly"),
            "edited": (mutate_comment(updated_at="2026-11-27T11:05:00Z"), "edited"),
            "other issue": (mutate_comment(issue_url=f"https://api.github.com/repos/{REPO}/issues/7"), "another issue"),
            "two blocks": (mutate_comment(body=comment_body(self.auth) * 2), "exactly one"),
            "payload differs": (lambda: self.auth.update(operations=["generate_tests"]), "differs"),
            "closed issue": (lambda: self.api.issues.update({42: {"state": "closed"}}), "not an open issue"),
            "pull request": (lambda: self.api.issues.update({42: {"state": "open", "pull_request": {}}}),
                             "not an open issue"),
            "wrong repo attestation": (lambda: self.auth["authority"].update(
                attestation="github-issue-comment:example-owner/other#42/1001"), "another repository"),
            "commit attestation": (lambda: self.auth["authority"].update(attestation="commit:abc"), "not a GitHub"),
            "authorizer not owner": (lambda: self.auth["authorizer"].update(login="mallory"), "configured owner"),
            "revoked": (lambda: self.book.revoke(self.auth["nonce"], OWNER, "x"), "revoked"),
            "deleted": (lambda: self.api.comments.pop("1001"), "not readable"),
        }
        for name, (mutate, message) in cases.items():
            with self.subTest(name):
                self.setUp()
                mutate()
                res = self.verifier.verify(self.auth)
                self.assertFalse(res.authenticated)
                self.assertIn(message, res.detail)
                self.tearDown()


class ProvenanceTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.api = FakeGitHub()
        self.book = StateBook(GitRefStore(init_repo(Path(self.tmp.name) / "s.git")), REPO, CLOCK)
        self.book.reserve("a" * 30, "T1", "sha256:" + "a" * 64)
        self.api.runs["77"] = {"repository": {"full_name": REPO}, "path": ".github/workflows/factory.yml",
                               "run_attempt": 1, "referenced_workflows": [
                                   {"path": "example-owner/software-factory/.github/workflows/factory-pipeline.yml@abc",
                                    "sha": "c" * 40}]}
        self.api.jobs["77", "1"] = [{"name": "execute", "conclusion": "success"}]
        self.prov = GitHubRunProvenance(self.api, self.book, "T1", ".github/workflows/factory.yml",
                                        "example-owner/software-factory", "c" * 40, {"execution": "execute"})
        self.ev = {"kind": "green_tests", "executor": {"identity": "factory-executor", "role": "executor",
                                                       "class": "execution"},
                   "run": {"id": "77", "attempt": 1, "job": "execute"}}

    def tearDown(self):
        self.tmp.cleanup()

    def test_stored_evidence_from_pinned_run_attested(self):
        self.book.add_evidence("T1", self.ev, {"run_id": "77", "job": "execute"})
        self.assertEqual(self.prov.attest(self.ev), "execution")

    def test_job_must_finish_successfully_in_the_exact_attempt(self):
        self.book.add_evidence("T1", self.ev, {"run_id": "77", "job": "execute"})
        for conclusion in (None, "failure", "cancelled"):
            with self.subTest(conclusion=conclusion):
                self.api.jobs["77", "1"][0]["conclusion"] = conclusion
                self.assertIsNone(self.prov.attest(self.ev))
        self.api.jobs["77", "2"] = [{"name": "execute", "conclusion": "success"}]
        self.assertIsNone(self.prov.attest(self.ev))

    def test_ledger_producer_run_must_match_the_evidence(self):
        self.book.add_evidence("T1", self.ev, {"run_id": "78", "job": "execute"})
        self.assertIsNone(self.prov.attest(self.ev))

    def test_refusals(self):
        self.assertIsNone(self.prov.attest(self.ev))                                   # not stored
        self.book.add_evidence("T1", self.ev, {"run_id": "77", "job": "execute"})
        forged = copy.deepcopy(self.ev)
        forged["kind"] = "regression"
        self.assertIsNone(self.prov.attest(forged))                                    # different record
        cases = [
            lambda r: r.update(path=".github/workflows/other.yml"),
            lambda r: r["referenced_workflows"][0].update(sha="d" * 40),
            lambda r: r.update(run_attempt=2),
            lambda r: r.update(repository={"full_name": "x/y"}),
        ]
        for mutate in cases:
            with self.subTest(mutate=mutate):
                saved = copy.deepcopy(self.api.runs["77"])
                mutate(self.api.runs["77"])
                self.prov._runs.clear()
                self.assertIsNone(self.prov.attest(self.ev))
                self.api.runs["77"] = saved
        agent = copy.deepcopy(self.ev)
        agent["executor"]["class"] = "agent_verdict"
        self.book.add_evidence("T1", agent, {"run_id": "77", "job": "execute"})
        self.prov._runs.clear()
        self.assertIsNone(self.prov.attest(agent))                                     # class not allowed for job


if __name__ == "__main__":
    unittest.main()
