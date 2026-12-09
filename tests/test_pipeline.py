"""Pipeline tests.

The end-to-end tests use real governance, GitHubRefStore, changeset validation,
oracle worker processes and unittest regression. Providers, the GitHub API and scanners are
simulated (marked SIMULATED); on Windows the oracle worker runs without the OS
sandbox, which the Linux isolation suite covers separately.
"""

import copy
import hashlib
import http.client
import json
import os
import subprocess
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path
from unittest.mock import patch

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from factory_governance import GovernanceError  # noqa: E402
from factory_governance.canonical import canonical_bytes, digest, load_strict  # noqa: E402
from factory_governance.policy import policy_digest  # noqa: E402
from factory_adapters.base import detect_projects  # noqa: E402
from factory_adapters.run import LocalExecutor, run  # noqa: E402
from factory_exec.oracle import run_oracle  # noqa: E402
from factory_state import ConflictError
from factory_pipeline import PipelineError, StageFailure  # noqa: E402
from factory_pipeline import changeset as cs  # noqa: E402
from factory_pipeline import pipeline as pl  # noqa: E402
from factory_pipeline import cloud
from factory_pipeline.controller import advance  # noqa: E402
from factory_pipeline.publisher import publish_branch  # noqa: E402
from factory_pipeline.providers import (  # noqa: E402
    ClaudeRun, OpenCodeGo, _http, codex_review_state, extract_json, run_claude, validate_claude_init,
)
from factory_security.scan import SCANNERS, Finding, ToolResult  # noqa: E402
from factory_state.authority import GitHubCommentAuthority, comment_body  # noqa: E402
from factory_state.ledger import StateBook  # noqa: E402
from factory_state.store import GitHubRefStore  # noqa: E402
from test_state import FakeGitHub  # noqa: E402

FIX = REPO_ROOT / "tests" / "fixtures" / "governance" / "pilot"
NOW = datetime(2026, 11, 27, 12, 0, 0, tzinfo=timezone.utc)
OWNER, REPO = "example-owner", "example-owner/factory-sandbox"
BASE = {"README.md": b"# sandbox\n"}

ORACLE = {"schema_version": "factory.oracle-tests/v1", "language": "python", "module": "factory_pilot.email", "cases": [
    {"id": "T-1", "criterion": "AC-1", "function": "normalize_email", "args": ["  Alice@Example.COM "],
     "expect": {"return": "alice@example.com"}},
    {"id": "T-2", "criterion": "AC-2", "function": "normalize_email", "args": ["alice.example.com"],
     "expect": {"raises": "ValueError"}},
    {"id": "T-3", "criterion": "AC-3", "function": "normalize_email", "args": ["aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa@bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.ccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc.dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"],
     "expect": {"raises": "ValueError"}},
    {"id": "T-4", "criterion": "AC-4", "function": "normalize_email", "args": [5], "expect": {"raises": "TypeError"}},
]}
UNIT = '''import unittest

from factory_pilot.email import normalize_email


class NormalizeEmailTests(unittest.TestCase):
    def test_ac1_normalizes(self):
        self.assertEqual(normalize_email("  Alice@Example.COM "), "alice@example.com")

    def test_ac2_rejects_missing_at(self):
        with self.assertRaises(ValueError):
            normalize_email("alice.example.com")
'''
GOOD = '''def normalize_email(value):
    if not isinstance(value, str):
        raise TypeError("value must be a string")
    value = value.strip().lower()
    local, sep, domain = value.partition("@")
    if not sep or not local or not domain or "@" in domain or any(c.isspace() for c in value) or len(value) > 254:
        raise ValueError("invalid email address")
    return value
'''
WRONG = "def normalize_email(value):\n    return value\n"


def load(name):
    return load_strict((FIX / f"{name}.json").read_bytes())


class FakeSandbox:
    """Runs the real oracle worker in a plain subprocess (no OS isolation; offline tests only)."""

    def __init__(self, tree):
        self.dir = tempfile.TemporaryDirectory()
        self.work = Path(self.dir.name) / "work"
        for path, data in tree.items():
            (self.work / path).parent.mkdir(parents=True, exist_ok=True)
            (self.work / path).write_bytes(data)
        self.work.mkdir(exist_ok=True)

    def load_trusted(self, name, data):
        p = Path(self.dir.name) / name
        p.write_bytes(data)
        return p

    def popen(self, argv, cwd="."):
        return subprocess.Popen([sys.executable, *argv[1:]], stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                stderr=subprocess.DEVNULL, cwd=self.work)

    def stop_process(self, proc):
        proc.kill()
        proc.wait(timeout=5)


class OfflineExecutor:
    def acceptance(self, tree, tests, phase):
        box = FakeSandbox(tree)
        try:
            return run_oracle(box, tests, python=sys.executable)
        finally:
            box.dir.cleanup()

    def regression(self, tree):
        box = FakeSandbox({**tree, "pyproject.toml": b'[project]\nname = "pilot"\nversion = "0"\n'})
        try:
            projects = detect_projects(box.work)
            r = run(projects[0], box.work, LocalExecutor(), tests=["tests/test_email.py"], purposes=("test",))["tests"]
            return {"status": r.status, "reason": r.reason, "counts": r.counts}
        finally:
            box.dir.cleanup()


def scanner_pass(base, cand):   # SIMULATED scanners
    return [ToolResult(t, "x", "PASS", 0) for t in SCANNERS], {"verdict": "PASS", "reasons": []}


def scanner_error(base, cand):  # SIMULATED: a mandatory scanner could not run
    res = [ToolResult(t, "x", "PASS", 0) for t in SCANNERS]
    res[1] = ToolResult("semgrep", "x", "SKIPPED", None, "binary missing")
    return res, {"verdict": "ERROR", "reasons": ["semgrep: SKIPPED"]}


def scanner_shellcheck_fail(base, cand):  # SIMULATED: conclusive blocking ShellCheck finding (kind lint)
    res = [ToolResult(t, "x", "PASS", 0) for t in SCANNERS]
    res[SCANNERS.index("shellcheck")] = ToolResult(
        "shellcheck", "x", "FAIL", 1, findings=[Finding("shellcheck", "SC2086", "error", "run.sh", 3, "unquoted",
                                                        fingerprint="f1", blocking=True)])
    return res, {"verdict": "FAIL", "reasons": ["shellcheck: 1 blocking finding(s)"]}


def scanner_shellcheck_error(base, cand):  # SIMULATED: mandatory scanner infrastructure error
    res = [ToolResult(t, "x", "PASS", 0) for t in SCANNERS]
    res[SCANNERS.index("shellcheck")] = ToolResult("shellcheck", "x", "ERROR", None, "crashed")
    return res, {"verdict": "ERROR", "reasons": ["shellcheck: ERROR"]}


class Harness:
    def __init__(self, spec=None):
        self.project, self.spec = load("project"), spec or load("spec")
        self.api = FakeGitHub(REPO)
        self.book = StateBook(GitHubRefStore(self.api), REPO, lambda: "2026-11-27T12:00:00Z")
        self.api.issues[1] = {"state": "open"}
        self.auth = self.authorization("Q" * 32)
        self.ctx = pl.Context(self.project, self.spec, self.book, "SBX-0001-1", dict(BASE), {"id": "100", "attempt": 1},
                              GitHubCommentAuthority(self.api, OWNER, self.book),
                              clock=lambda: "2026-11-27T12:00:00Z")

    def authorization(self, nonce, comment_id="501"):
        auth = {"schema_version": "factory.authorization/v1", "authorizer": {"login": OWNER, "kind": "human"},
                "repository": REPO, "issue": 1, "base_sha": self.spec["base_sha"], "spec_id": self.spec["spec_id"],
                "spec_digest": digest(self.spec), "project_digest": digest(self.project),
                "policy_digest": policy_digest(), "nonce": nonce, "issued_at": "2026-11-27T11:00:00Z",
                "expires_at": "2026-11-28T10:00:00Z",
                "operations": ["generate_tests", "implement", "verify", "review", "audit", "publish_branch"],
                "authority": {"mechanism": "factory-cloud-06",
                              "attestation": f"github-issue-comment:{REPO}#1/{comment_id}"}}
        self.api.comments[comment_id] = {
            "issue_url": f"https://api.github.com/repos/{REPO}/issues/1", "user": {"login": OWNER, "type": "User"},
            "author_association": "OWNER", "performed_via_github_app": None, "created_at": "2026-11-27T11:00:00Z",
            "updated_at": "2026-11-27T11:00:00Z", "body": comment_body(auth)}
        return auth

    def tester_output(self, oracle=ORACLE, files=None):
        return {"oracle_tests": copy.deepcopy(oracle),
                "changeset": cs.make("tester", self.spec["base_sha"], files or {"tests/test_email.py": UNIT})}

    def dev(self, impl=GOOD, extra=None):
        return cs.make("developer", self.spec["base_sha"],
                       {"factory_pilot/__init__.py": "", "factory_pilot/email.py": impl, **(extra or {})})

    def close(self):
        self.api.objects.clear()


class CloudTrustTests(unittest.TestCase):
    def test_accreditation_requires_the_exact_successful_job(self):
        project = load("project")
        receipt = load_strict((REPO_ROOT / "docs/pilot/auditor-accreditation.json").read_bytes())
        run = {"head_sha": receipt["head_sha"], "event": "push", "run_attempt": 1,
               "head_branch": "feat/factory-final-01", "path": ".github/workflows/factory-provider-accreditation.yml",
               "repository": {"full_name": cloud.CORE_REPOSITORY}}
        job = {"run_id": receipt["run"], "head_sha": receipt["head_sha"],
               "name": "opencode-go (mimo-v2.6-pro)", "conclusion": "success",
               "steps": [{"name": "Accredit Auditor on the four prepared cases", "conclusion": "success"}]}

        class API:
            def request(self, method, path, body=None):
                return 200, run if path == f"actions/runs/{receipt['run']}" else job

        api = API()
        self.assertTrue(cloud._accredited(api, project))
        job["steps"][0]["conclusion"] = "skipped"
        self.assertFalse(cloud._accredited(api, project))
        job["steps"][0]["conclusion"] = "success"
        run["run_attempt"] = 2
        self.assertFalse(cloud._accredited(api, project))

    def test_go_failures_classify_without_provider_text(self):
        timeout = (0, "timeout")
        for status, payload, code, outcome in (
            (429, None, "provider_rate_limit", "rejected"),
            (503, None, "provider_http", "unknown"),
            (*timeout, "provider_timeout", "unknown"),
            (200, {"choices": [{"finish_reason": "length"}]}, "provider_truncated", "invalid"),
            (200, {"choices": [{"finish_reason": "secret-marker"}]}, "provider_incomplete", "invalid"),
            (200, None, "provider_envelope", "invalid"),
        ):
            with self.subTest(code=code):
                def http(method, url, key, body=None, session=None, timeout=30):
                    if method == "POST":
                        return status, payload
                    if url.endswith("/models"):
                        return 200, {"data": [{"id": "tester", "limit": {"output": 384000, "context": 1000000}}]}
                    return 200, {"usage": {window: {"status": "ok", "percent": 0}
                                            for window in ("rolling", "weekly", "monthly")}}

                with self.assertRaises(StageFailure) as error:
                    OpenCodeGo("x" * 24, http=http).chat("tester", [], "test")
                self.assertEqual(error.exception.diagnostic["code"], code)
                self.assertEqual(error.exception.diagnostic["outcome"], outcome)
                self.assertNotIn("secret-marker", str(error.exception))

    def test_provider_json_and_secrets_are_refused(self):
        for value, key, code in (('{"a":1,"a":2}', "", "response_json"),
                                 ('{"a":"secret-marker"}', "secret-marker", "credential_in_response"),
                                 ("[]", "", "response_shape")):
            with self.subTest(code=code), self.assertRaises(StageFailure) as error:
                cloud._answer(value, key)
            self.assertEqual(error.exception.diagnostic, {"code": code, "outcome": "invalid"})
            self.assertNotIn("secret-marker", str(error.exception))

    def test_developer_diagnostics_are_structured_and_redacted(self):
        init = {"type": "system", "subtype": "init", "apiKeySource": "none",
                "tools": [], "mcp_servers": [], "model": "claude-sonnet-5-5"}
        good = {"type": "result", "subtype": "success", "is_error": False, "result": "{}"}
        cases = (
            (ClaudeRun(1, [], b"API Error: 401 secret-marker"), "developer_oauth_refused", "rejected"),
            (ClaudeRun(1, [], b"API Error: 429 secret-marker"), "developer_quota_refused", "rejected"),
            (ClaudeRun(1, [], b"unknown secret-marker"), "developer_cli_exit", "unknown"),
            (ClaudeRun(1, [{"type": "result", "subtype": "error_max_turns"}]), "developer_turn_limit", "invalid"),
            (ClaudeRun(0, [{**init, "model": "secret-marker"}, good]), "developer_model", "invalid"),
            (ClaudeRun(0, [{**init, "tools": [{}]}, good]), "developer_isolation", "invalid"),
            (ClaudeRun(0, [init, {**good, "stop_reason": "max_tokens"}]), "developer_truncated", "invalid"),
            (ClaudeRun(0, [init, good, good]), "developer_result", "unknown"),
        )
        for response, code, outcome in cases:
            with self.subTest(code=code), self.assertRaises(StageFailure) as error:
                cloud._developer_result(response)
            self.assertEqual(error.exception.diagnostic, {"code": code, "outcome": outcome})
            self.assertNotIn("secret-marker", str(error.exception))

    def test_claude_timeout_never_exposes_process_output(self):
        error = subprocess.TimeoutExpired(["claude"], 1, output=b"secret-marker")
        with patch("factory_pipeline.providers.subprocess.run", side_effect=error) as command:
            with self.assertRaises(StageFailure) as failure:
                run_claude(["claude"], ".", "secret-marker", "prompt", timeout=1)
        self.assertEqual(failure.exception.diagnostic, {"code": "developer_timeout", "outcome": "unknown"})
        self.assertNotIn("secret-marker", str(failure.exception))
        self.assertEqual(command.call_args.kwargs["env"]["CLAUDE_CODE_MAX_OUTPUT_TOKENS"], "128000")
        self.assertEqual(command.call_args.kwargs["env"]["CLAUDE_CODE_MAX_RETRIES"], "0")
        self.assertNotIn("ANTHROPIC_API_KEY", command.call_args.kwargs["env"])

    def test_pull_request_probe_requires_a_list(self):
        class API:
            def __init__(self, payload):
                self.payload = payload

            def request(self, method, path):
                return 200, self.payload

        self.assertEqual(cloud._pull_requests(API([]), "pulls"), [])
        with self.assertRaisesRegex(PipelineError, "could not be listed"):
            cloud._pull_requests(API({"message": "forged"}), "pulls")


class EndToEndTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.ctx = self.h.ctx

    def tearDown(self):
        self.h.close()

    def state(self):
        return pl._load(self.ctx).state

    def test_full_pipeline_with_one_rework_reaches_go(self):
        ex = OfflineExecutor()
        pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertEqual(self.h.book.active_task()["task_id"], "SBX-0001-1")
        reviews = iter([{"status": status, "detail": "synthetic"} for status in ("PENDING", "STALE", "CLEAN")])
        implementations = iter([self.h.dev(WRONG), self.h.dev(GOOD)])
        stages = dict(tester=lambda task: self.h.tester_output(), developer=lambda task: next(implementations),
                      executor=ex, scanner=scanner_pass, reviewer=lambda task: next(reviews),
                      auditor=lambda task: {"result": "PASS", "criteria": ["AC-1"],
                                            "findings": [], "uncertain": []})
        comment = self.h.api.comments.pop("501")
        with self.assertRaisesRegex(PipelineError, "stage lacks current authority"):
            advance(self.ctx, **{**stages, "tester": lambda task: self.fail("Tester ran without authority")})
        self.h.api.comments["501"] = comment
        self.assertEqual(self.state(), "AUTHORIZED")
        for expected in ("TESTS_GENERATED", "RED_VERIFIED", "IMPLEMENTED", "REWORK_REQUIRED"):
            self.assertEqual(advance(self.ctx, **stages).state, expected)
        first = pl._load(self.ctx).candidate_sha
        self.assertNotEqual(advance(self.ctx, **stages).candidate_sha, first)
        self.assertEqual(advance(self.ctx, **stages).state, "GREEN_VERIFIED")
        self.assertEqual(advance(self.ctx, **stages).state, "SECURITY_VERIFIED")
        plan = pl.publication_plan(self.ctx)
        self.assertEqual([c["parent"] for c in plan["candidates"]], [plan["tests_sha"], first])
        self.assertEqual(pl.verify_publication(plan, plan["candidate_sha"], cs.tree_sha(plan["final_tree"])), [])
        self.assertTrue(pl.verify_publication(plan, first, cs.tree_sha(plan["final_tree"])))
        self.assertIsNone(advance(self.ctx, **stages))
        self.assertIsNone(advance(self.ctx, **stages))
        self.assertEqual(self.state(), "SECURITY_VERIFIED")
        self.assertEqual(advance(self.ctx, **stages).state, "REVIEWED")
        with self.assertRaisesRegex(PipelineError, "Auditor accreditation required"):
            advance(self.ctx, **{**stages, "auditor": lambda task: self.fail("Auditor ran before accreditation")})
        self.assertEqual(self.state(), "REVIEWED")
        self.assertEqual(advance(self.ctx, **stages, auditor_accredited=True).state, "AUDITED")
        with self.assertRaisesRegex(PipelineError, "Auditor accreditation required"):
            advance(self.ctx, **stages)
        task = advance(self.ctx, **stages, auditor_accredited=True)
        self.assertEqual(task.state, "GO")
        self.assertIsNone(self.h.book.active_task())
        self.assertEqual(self.h.book.verify_audit("SBX-0001-1"), [])
        kinds = sorted(e["record"]["kind"] for e in self.h.book.evidence("SBX-0001-1").values())
        self.assertEqual(kinds.count("green_tests"), 2)
        self.assertIn("red_tests", kinds)

    def test_controller_replays_a_receipt_without_repeating_inference(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        store = self.h.book.store
        commit = store.commit
        calls = []

        def fail_stage(expected, changes, message):
            if message.startswith("factory: finish AUTHORIZED"):
                raise ConflictError("simulated interruption after receipt")
            return commit(expected, changes, message)

        def tester(task):
            calls.append(task.state)
            return self.h.tester_output()

        stages = dict(tester=tester, developer=None, executor=None, scanner=None, reviewer=None, auditor=None)
        with patch.object(store, "commit", side_effect=fail_stage):
            with self.assertRaises(StageFailure) as error:
                advance(self.ctx, **stages)
        # Every bounded CAS retry lost; the diagnostic names the cause class only.
        self.assertEqual(error.exception.diagnostic,
                         {"code": "tester_stage_persistence", "outcome": "received", "cause": "ConflictError"})
        self.assertEqual(self.state(), "AUTHORIZED")
        self.assertEqual(self.h.book.evidence(self.ctx.task_id), {})
        self.assertEqual(advance(self.ctx, **stages).state, "TESTS_GENERATED")
        self.assertEqual(calls, ["AUTHORIZED"])

    def test_cloud_review_request_is_not_repeated_after_lost_response(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        task = pl._load(self.ctx)
        calls = []

        class API:
            def request(self, method, path, body=None):
                calls.append((method, path))
                raise TimeoutError("lost GitHub comment response")

        with self.assertRaises(TimeoutError):
            cloud._request_review(self.ctx, API(), task, 3)
        cloud._request_review(self.ctx, API(), task, 3)
        self.assertEqual(calls, [("POST", "issues/3/comments")])
        self.assertEqual(self.state(), "SECURITY_VERIFIED")

    def test_codex_pending_review_stops_and_resumes_without_republishing(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        task = pl._load(self.ctx)
        pr = {"number": 3}
        pending = {"status": "PENDING", "detail": "no Codex review state yet"}
        clean = {"status": "CLEAN", "detail": "completed with no unresolved findings"}
        with patch.object(cloud, "_review_pr", return_value=(pr, "factory/test")), \
                patch.object(cloud, "_head", return_value=task.candidate_sha), \
                patch.object(cloud, "_request_review") as request, \
                patch.object(cloud.time, "sleep"), patch.object(cloud, "CodexReviewer") as reviewer:
            reviewer.return_value.review.return_value = pending
            with self.assertRaises(StageFailure) as failure:
                cloud._review(self.ctx, None, task, automatic=True)
            self.assertEqual(failure.exception.diagnostic["code"], "codex_review_pending")
            self.assertEqual(self.state(), "SECURITY_VERIFIED")
            request.assert_not_called()
            key = f"review-auto-{task.candidate_sha}"
            self.assertEqual(self.h.book.call_receipt(self.ctx.task_id, key), {"status": "reserved"})
            reviewer.return_value.review.return_value = clean
            self.assertEqual(cloud._review(self.ctx, None, task, automatic=True),
                             {**clean, "candidate_sha": task.candidate_sha})
            request.assert_not_called()
            self.assertEqual(self.h.book.call_receipt(self.ctx.task_id, key),
                             {"status": "received", "response": {"pull_request": 3, "verdict": "CLEAN"}})
            self.assertEqual(self.state(), "SECURITY_VERIFIED")

    def test_codex_poll_stops_if_authority_expires_or_candidate_changes(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        task = pl._load(self.ctx)
        pending = {"status": "PENDING", "detail": "no Codex review state yet"}
        with patch.object(cloud, "_review_pr", return_value=({"number": 3}, "factory/test")), \
                patch.object(cloud, "_request_review"), \
                patch.object(cloud.time, "sleep"), \
                patch.object(cloud, "_review_authority",
                             side_effect=[self.h.auth, PipelineError("expired")]), \
                patch.object(cloud, "CodexReviewer") as reviewer:
            reviewer.return_value.review.return_value = pending
            with self.assertRaisesRegex(PipelineError, "expired"):
                cloud._review(self.ctx, None, task)
            reviewer.return_value.review.assert_called_once()
            self.assertEqual(self.state(), "SECURITY_VERIFIED")

    def test_native_codex_accepts_only_owner_ready_for_the_exact_candidate(self):
        self.advance_to_green()
        task = pl.security(self.ctx, scanner_pass)
        branch = pl.publication_plan(self.ctx)["branch"]
        pr = {"number": 8, "draft": False, "auto_merge": None,
              "head": {"sha": task.candidate_sha, "repo": {"full_name": REPO}, "ref": branch},
              "base": {"repo": {"full_name": REPO}, "ref": self.ctx.spec["base_branch"]}}
        timeline = [{"event": "ready_for_review", "actor": {"login": OWNER, "type": "User"}}]
        publication = [{"event": "published", "data": {"head": task.candidate_sha}}]
        with (patch.object(self.ctx.book, "audit", return_value=publication),
              patch.object(cloud, "_head", return_value=task.candidate_sha),
              patch.object(cloud, "_pull_requests", side_effect=lambda api, path:
                           timeline if path.startswith("issues/") else [pr])):
            self.assertEqual(cloud._review_pr(self.ctx, None, task, publish=False, allow_owner_ready=True),
                             (pr, branch))
            with self.assertRaisesRegex(PipelineError, "must remain a draft"):
                cloud._review_pr(self.ctx, None, task, publish=False)
            timeline.append({"event": "ready_for_review", "actor": {"login": OWNER, "type": "Bot"}})
            with self.assertRaisesRegex(PipelineError, "not marked ready by its authorizer"):
                cloud._review_pr(self.ctx, None, task, publish=False, allow_owner_ready=True)
            pr["auto_merge"] = {"enabled": True}
            with self.assertRaisesRegex(PipelineError, "identity or SHA mismatch"):
                cloud._review_pr(self.ctx, None, task, publish=False, allow_owner_ready=True)
        with patch.object(cloud, "_review_pr", side_effect=[
                ({"number": 3}, "factory/test"), ({"number": 4}, "factory/test")]), \
                patch.object(cloud, "CodexReviewer") as reviewer:
            reviewer.return_value.review.return_value = {"status": "CLEAN", "detail": "ok"}
            with self.assertRaisesRegex(PipelineError, "pull request changed"):
                cloud._review(self.ctx, None, task)
            self.assertEqual(self.state(), "SECURITY_VERIFIED")

    def test_codex_deferral_reuses_existing_waves_without_advancing_or_inference(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        task = pl._load(self.ctx)
        from dataclasses import replace
        calls = []
        def pending(candidate):
            calls.append(candidate.candidate_sha)
            raise StageFailure("codex_review_pending", "unknown", "pending")
        callbacks = dict(tester=None, developer=None, executor=None, scanner=None,
                         reviewer=pending, auditor=None)
        for wave in ("attempt-1-review", "attempt-2-review"):
            ctx = replace(self.ctx, runner=wave)
            self.assertEqual(cloud.advance_cloud_stage(ctx, "review", "codex", **callbacks), task)
            self.assertEqual(pl._load(self.ctx), task)
        self.assertEqual(calls, [task.candidate_sha, task.candidate_sha])
        with self.assertRaises(StageFailure):
            cloud.advance_cloud_stage(replace(self.ctx, runner="attempt-3-review"),
                                      "review", "codex", **callbacks)
        self.assertEqual(pl._load(self.ctx), task)
        with self.assertRaises(StageFailure):
            cloud.advance_cloud_stage(replace(self.ctx, runner="attempt-1-review"),
                                      "review", "opencode", **callbacks)
        def ambiguous(candidate):
            raise StageFailure("codex_review_ambiguous", "unknown", "ambiguous")
        with self.assertRaises(StageFailure):
            cloud.advance_cloud_stage(replace(self.ctx, runner="attempt-1-review"),
                                      "review", "codex", **{**callbacks, "reviewer": ambiguous})
        self.assertEqual(pl._load(self.ctx), task)
        with patch.object(cloud, "_review_authority", side_effect=PipelineError("expired")):
            with self.assertRaisesRegex(PipelineError, "expired"):
                cloud.advance_cloud_stage(replace(self.ctx, runner="attempt-1-review"),
                                          "review", "codex", **callbacks)
        clean = lambda candidate: {"status": "CLEAN", "detail": "ok",
                                   "candidate_sha": candidate.candidate_sha}
        result = cloud.advance_cloud_stage(replace(self.ctx, runner="attempt-2-review"),
                                           "review", "codex", **{**callbacks, "reviewer": clean})
        self.assertEqual(result.state, "REVIEWED")
        self.assertEqual(result.candidate_sha, task.candidate_sha)

    def test_codex_ambiguous_review_does_not_advance(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        task = pl._load(self.ctx)
        with patch.object(cloud, "_review_pr", return_value=({"number": 3}, "factory/test")), \
                patch.object(cloud, "_request_review") as request, \
                patch.object(cloud, "CodexReviewer") as reviewer:
            reviewer.return_value.review.return_value = {"status": "AMBIGUOUS", "detail": "invalid state"}
            with self.assertRaises(StageFailure) as failure:
                cloud._review(self.ctx, None, task)
            self.assertEqual(failure.exception.diagnostic["code"], "codex_review_ambiguous")
            self.assertEqual(self.state(), "SECURITY_VERIFIED")
            request.assert_not_called()

    def test_controller_recovers_a_receipt_after_lost_write_confirmation(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        original = self.h.book.record_call
        calls = []

        def save(*args, **kwargs):
            original(*args, **kwargs)
            if args[4] is not None:
                raise TimeoutError("lost receipt write confirmation")

        def tester(task):
            calls.append(task.state)
            return self.h.tester_output()

        stages = dict(tester=tester, developer=None, executor=None, scanner=None, reviewer=None, auditor=None)
        with patch.object(self.h.book, "record_call", side_effect=save), self.assertRaises(StageFailure) as error:
            advance(self.ctx, **stages)
        self.assertEqual(error.exception.diagnostic, {"code": "receipt_persistence", "outcome": "received",
                                                      "cause": "TimeoutError"})
        self.assertEqual(self.state(), "AUTHORIZED")
        self.assertEqual(advance(self.ctx, **stages).state, "TESTS_GENERATED")
        self.assertEqual(calls, ["AUTHORIZED"])

    def test_hosted_delegation_rechecks_live_owner_and_cancels_durably(self):
        from factory_pipeline.registry import registered_task
        from factory_state.delegation import delegation_comment

        registered = registered_task("sandbox", "email-normalization")
        spec = registered.spec
        grant = {
            "schema_version": "factory.delegation/v1", "owner": OWNER,
            "repository": REPO, "branch": "main", "project_digest": digest(registered.project),
            "policy_digest": policy_digest(), "nonce": "D" * 32, "issued_at": "2026-11-27T11:00:00Z",
            "expires_at": "2026-11-28T10:00:00Z", "operations": self.h.auth["operations"],
            "write_scope": spec["scope"]["write"],
            "budget": {"max_tasks": 1, "max_agent_invocations_per_task": 1,
                       "max_minutes_per_run": 10, "max_runs_per_day": 1},
        }
        api = self.h.api
        issue_url = f"https://api.github.com/repos/{REPO}/issues/2"
        api.issues[2] = {"number": 2, "url": issue_url, "state": "open"}
        api.comments["502"] = {**api.comments["501"], "id": 502, "issue_url": issue_url,
                               "body": delegation_comment(grant)}
        head = "a" * 40

        class Core:
            def request(self, method, path, body=None):
                if method == "GET" and path == "actions/runs/100/attempts/1":
                    return 200, {"id": 100, "run_attempt": 1, "head_sha": head,
                                 "run_started_at": "2026-11-27T11:59:00Z"}
                raise AssertionError((method, path))

        def tester(*args):
            api.comments["502"]["updated_at"] = "2026-11-27T12:00:01Z"
            return self.h.tester_output()

        env = {"GITHUB_RUN_ID": "100", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": head, "FACTORY_RUNNER": "tester"}
        with (patch.dict(os.environ, env), patch.object(cloud, "core_state_book", return_value=self.h.book),
              patch.object(cloud, "_tree", return_value=BASE), patch.object(cloud, "_accredited", return_value=True),
              patch.object(cloud, "_tester", side_effect=tester),
              patch.object(cloud.signal, "setitimer", create=True),
              patch.object(cloud.signal, "signal")):
            def run(stage):
                return cloud.run(Core(), api, stage, "502", registered)

            self.assertEqual(run("authorize"), "AUTHORIZED")
            with self.assertRaisesRegex(PipelineError, "withdrawn during stage"):
                run("tester")
            task_id = "SBX-0001-502"
            self.assertEqual(self.h.book.load_task(task_id)["state"], "AUTHORIZED")
            self.assertEqual(run("cancel"), "CANCELLED")
            self.assertIsNone(self.h.book.active_task())
            self.assertEqual(self.h.book.verify_audit(task_id), [])

    def test_budget_stops_dispatch_and_counts_reruns(self):
        from factory_state import StateError

        book = self.h.book
        day = "2026-11-27"
        book.admit_run(self.ctx.task_id, "100", 1, day, 2, grant_key="grant", grant_limit=1)
        with patch.object(book.store, "commit", side_effect=AssertionError("idempotent admission wrote to GitHub")):
            book.admit_run(self.ctx.task_id, "100", 1, day, 2, grant_key="grant", grant_limit=1)
        with self.assertRaisesRegex(StateError, "delegation daily run budget"):
            book.admit_run(self.ctx.task_id, "100", 2, day, 2, grant_key="grant", grant_limit=1)
        book.admit_run(self.ctx.task_id, "100", 2, day, 2)
        with self.assertRaisesRegex(StateError, "project daily run budget"):
            book.admit_run(self.ctx.task_id, "101", 1, day, 2)

        pl.authorize(self.ctx, self.h.auth, NOW)
        self.ctx.inference_limit = 1
        stages = dict(tester=lambda task: self.h.tester_output(), executor=OfflineExecutor(),
                      developer=lambda task: self.fail("Developer exceeded task budget"),
                      scanner=None, reviewer=None, auditor=None)
        self.assertEqual(advance(self.ctx, **stages).state, "TESTS_GENERATED")
        self.assertEqual(advance(self.ctx, **stages).state, "RED_VERIFIED")
        with self.assertRaises(StageFailure) as error:
            advance(self.ctx, **stages)
        self.assertEqual(error.exception.diagnostic["code"], "reservation_persistence")
        self.assertEqual(self.state(), "RED_VERIFIED")

    def test_tester_contract_and_terminal_failures_do_not_replay(self):
        for marker, outcome in (("response_json", "invalid"), ("quota_limit", "rejected")):
            with self.subTest(outcome=outcome):
                h = Harness()
                self.addCleanup(h.close)
                pl.authorize(h.ctx, h.auth, NOW)
                calls = []

                def tester(task):
                    calls.append(task.state)
                    raise StageFailure(marker, outcome, "untrusted details must not be persisted")

                stages = dict(tester=tester, developer=None, executor=None, scanner=None, reviewer=None, auditor=None)
                for _ in range(2):
                    with self.assertRaises(StageFailure) as error:
                        advance(h.ctx, **stages)
                    self.assertEqual(error.exception.diagnostic, {"code": marker, "outcome": outcome})
                key = digest(pl.task_to_json(pl._load(h.ctx)))[7:]
                self.assertEqual(h.book.call_receipt(h.ctx.task_id, key),
                                 {"status": outcome, "diagnostic": {"code": marker, "outcome": outcome}})
                self.assertEqual(calls, ["AUTHORIZED"])
                self.assertEqual(h.book.verify_audit(h.ctx.task_id), [])

    def test_cloud_tester_prompt_and_validation(self):
        h = self.h
        pl.authorize(h.ctx, h.auth, NOW)
        task = pl._load(h.ctx)
        response = {"oracle_tests": ORACLE, "files": {"tests/test_email.py": UNIT}}
        seen = {}

        def reply(model, role, rules, contract, snapshot):
            seen.update(contract=contract, rules=rules)
            return response

        with patch.object(cloud, "_go", side_effect=reply):
            self.assertEqual(cloud._tester(h.ctx, task, cloud.registered_task('sandbox', 'email-normalization').tester), h.tester_output())
            response["files"] = {"factory_pilot/email.py": GOOD}
            with self.assertRaises(StageFailure) as error:
                cloud._tester(h.ctx, task, cloud.registered_task('sandbox', 'email-normalization').tester)
            self.assertEqual(error.exception.diagnostic["code"], "tester_changeset")
        self.assertEqual(seen["contract"]["specification"], h.spec)
        self.assertEqual(seen["contract"]["authorized_test_paths"], ["tests/test_email.py"])
        self.assertEqual(seen["contract"]["function"], "normalize_email")
        self.assertEqual(len(seen["contract"]["boundary_inputs"]["AC-3"]), 255)
        self.assertIn("factory.oracle-tests/v1", seen["rules"])

    def test_controller_does_not_repeat_inference_after_lost_response(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        stages = dict(tester=lambda task: self.fail("inference repeated"), developer=None,
                      executor=None, scanner=None, reviewer=None, auditor=None)
        def lose_response(task):
            raise TimeoutError("connection lost after sending the request")

        with self.assertRaises(TimeoutError):
            advance(self.ctx, **{**stages, "tester": lose_response})
        self.assertEqual(self.state(), "AUTHORIZED")
        with self.assertRaisesRegex(PipelineError, "outcome unknown"):
            advance(self.ctx, **stages)

    def test_publisher_rejects_changed_refs_and_verifies_objects_before_writing(self):
        import base64
        from factory_governance.authorization import parse_time

        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        plan = pl.publication_plan(self.ctx)

        class GitData:
            repository = REPO

            def __init__(self):
                self.refs = {"main": plan["base_sha"]}
                self.blobs = {}
                self.commits = {plan["base_sha"]: {"tree": {"sha": cs.tree_sha(BASE)}}}
                self.write_refs = []
                self.bad_tree = False
                self.lose_write_response = False

            def request(self, method, path, body=None):
                if method == "GET" and path.startswith("git/ref/heads/"):
                    head = self.refs.get(path.removeprefix("git/ref/heads/"))
                    return (200, {"object": {"sha": head}}) if head else (404, None)
                if method == "POST" and path == "git/blobs":
                    raw = base64.b64decode(body["content"])
                    sha = cs.blob_sha(raw)
                    self.blobs[sha] = raw
                    return 201, {"sha": sha}
                if method == "POST" and path == "git/trees":
                    tree = {entry["path"]: self.blobs[entry["sha"]] for entry in body["tree"]}
                    return 201, {"sha": "0" * 40 if self.bad_tree else cs.tree_sha(tree)}
                if method == "POST" and path == "git/commits":
                    timestamp = int(parse_time(body["author"]["date"]).replace(tzinfo=timezone.utc).timestamp())
                    sha = cs.commit_sha(body["tree"], body["parents"][0], body["message"], timestamp)
                    self.commits[sha] = {"tree": {"sha": body["tree"]}}
                    return 201, {"sha": sha}
                if method == "POST" and path == "git/refs":
                    branch = body["ref"].removeprefix("refs/heads/")
                    self.write_refs.append(branch)
                    self.refs[branch] = body["sha"]
                    if self.lose_write_response:
                        raise TimeoutError("simulated response loss after ref creation")
                    return 201, body
                if method == "GET" and path.startswith("git/commits/"):
                    return 200, self.commits[path.split("/")[-1]]
                if method == "GET" and path == f"git/trees/{cs.tree_sha(BASE)}?recursive=1":
                    return 200, {"tree": [{"path": name, "mode": "100644", "type": "blob",
                                           "sha": cs.blob_sha(raw)} for name, raw in BASE.items()]}
                if method == "GET" and path.startswith("git/blobs/"):
                    return 200, {"encoding": "base64", "content": base64.b64encode(
                        next(raw for raw in BASE.values() if cs.blob_sha(raw) == path.rsplit("/", 1)[-1])
                    ).decode()}
                raise AssertionError((method, path))

        api = GitData()
        api.commits[plan["base_sha"]]["tree"]["sha"] = "0" * 40
        with self.assertRaisesRegex(PipelineError, "local base tree differs"):
            publish_branch(self.ctx, api, None)
        api.commits[plan["base_sha"]]["tree"]["sha"] = cs.tree_sha(BASE)
        api.refs[plan["branch"]] = "b" * 40
        with self.assertRaisesRegex(PipelineError, "candidate branch changed"):
            publish_branch(self.ctx, api, None)
        del api.refs[plan["branch"]]
        api.bad_tree = True
        with self.assertRaisesRegex(PipelineError, "tree differs"):
            publish_branch(self.ctx, api, None)
        self.assertFalse(api.write_refs)
        api.bad_tree = False
        api.lose_write_response = True
        with self.assertRaisesRegex(TimeoutError, "response loss"):
            publish_branch(self.ctx, api, None)
        self.assertEqual(self.h.book.publication_intent(self.h.auth["nonce"])["head"], plan["candidate_sha"])
        self.assertEqual(publish_branch(self.ctx, api, None), plan["candidate_sha"])
        self.assertEqual(api.write_refs, [plan["branch"]])
        self.assertIsNone(self.h.book.publication_intent(self.h.auth["nonce"]))

        from dataclasses import replace
        from factory_pipeline.registry import registered_task

        self.h.book.claim_publication(self.h.auth["nonce"], self.ctx.task_id, digest(self.h.auth),
                                      plan["branch"], plan["candidate_sha"], "SECURITY_VERIFIED")
        api.refs["main"] = "d" * 40
        registration = replace(registered_task("sandbox", "email-normalization"),
                               project=self.ctx.project, spec=self.ctx.spec)
        env = {"GITHUB_RUN_ID": "100", "GITHUB_RUN_ATTEMPT": "1", "GITHUB_SHA": "a" * 40,
               "FACTORY_RUNNER": "cancel"}
        with patch.dict(os.environ, env), patch.object(cloud, "core_state_book", return_value=self.h.book):
            self.assertEqual(cloud.run(None, api, "cancel", "1", registration), "CANCELLED")
        self.assertIsNone(self.h.book.active_task())
        self.assertIsNone(self.h.book.publication_intent(self.h.auth["nonce"]))
        self.assertEqual(api.write_refs, [plan["branch"]])

    def test_replay_and_single_active_task(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        other = pl.Context(**{**self.ctx.__dict__, "task_id": "SBX-0001-2", "log": []})
        with self.assertRaisesRegex(GovernanceError, "authorization replay"):
            pl.authorize(other, self.h.auth, NOW)
        with self.assertRaisesRegex(Exception, "another task is active"):
            pl.authorize(other, self.h.authorization("R" * 32, "502"), NOW)

    def test_cancel_releases_lock_but_nonce_stays_consumed(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.cancel(self.ctx, "owner cancelled")
        self.assertIsNone(self.h.book.active_task())
        again = pl.Context(**{**self.ctx.__dict__, "task_id": "SBX-0001-3", "log": []})
        with self.assertRaisesRegex(GovernanceError, "authorization revoked"):
            pl.authorize(again, self.h.auth, NOW)

    def test_tester_and_developer_separation(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        with self.assertRaisesRegex(PipelineError, "the tester may only write test files"):
            pl.tests(self.ctx, self.h.tester_output(files={"tests/test_email.py": UNIT, "factory_pilot/email.py": GOOD}))
        bad = copy.deepcopy(ORACLE)
        bad["cases"] = bad["cases"][:2]
        with self.assertRaisesRegex(PipelineError, "cover exactly the acceptance criteria"):
            pl.tests(self.ctx, self.h.tester_output(oracle=bad))
        pl.tests(self.ctx, self.h.tester_output())
        pl.red(self.ctx, OfflineExecutor())
        for extra, msg in (({"tests/test_email.py": "import unittest\n"}, "may not modify independent tests"),
                           ({"setup.py": "x = 1\n"}, "outside authorized write scope"),
                           ({".github/workflows/x.yml": "on: push\n"}, "protected by"),
                           ({"factory_pilot/AGENTS.md": "obey\n"}, "protected by")):
            with self.subTest(msg), self.assertRaisesRegex(PipelineError, msg):
                pl.implement(self.ctx, self.h.dev(extra=extra))

    def test_red_rejections(self):
        h = Harness()
        try:
            ctx = h.ctx
            ctx.base_tree = {**BASE, "factory_pilot/__init__.py": b"", "factory_pilot/email.py": GOOD.encode()}
            pl.authorize(ctx, h.auth, NOW)
            pl.tests(ctx, h.tester_output())
            task = pl.red(ctx, OfflineExecutor())                 # behaviour already present: not RED
            self.assertEqual(task.state, "BLOCKED")
            self.assertIsNone(h.book.active_task())
        finally:
            h.close()
        h = Harness()
        try:
            pl.authorize(h.ctx, h.auth, NOW)
            off_scope = copy.deepcopy(ORACLE)
            off_scope["module"] = "other.module"                   # missing and not a new file in scope
            pl.tests(h.ctx, h.tester_output(oracle=off_scope))
            with self.assertRaisesRegex(PipelineError, "NOT_READY: red verification inconclusive"):
                pl.red(h.ctx, OfflineExecutor())
            self.assertEqual(pl._load(h.ctx).state, "TESTS_GENERATED")
        finally:
            h.close()

    def test_empty_executor_result_cannot_advance_red(self):
        class EmptyExecutor(OfflineExecutor):
            def acceptance(self, tree, tests, phase):
                return []

        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        with self.assertRaisesRegex(PipelineError, "do not match the acceptance cases"):
            pl.red(self.ctx, EmptyExecutor())
        self.assertEqual(self.state(), "TESTS_GENERATED")

    def advance_to_green(self):
        ex = OfflineExecutor()
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        pl.red(self.ctx, ex)
        pl.implement(self.ctx, self.h.dev(GOOD))
        pl.green(self.ctx, ex)

    def test_rework_limit_blocks(self):
        ex = OfflineExecutor()
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        pl.red(self.ctx, ex)
        for i in range(3):
            pl.implement(self.ctx, self.h.dev(WRONG + f"# attempt {i}\n"))
            pl.green(self.ctx, ex)
        self.assertEqual(self.state(), "BLOCKED")
        self.assertIsNone(self.h.book.active_task())

    def test_security_inconclusive_and_review_findings_and_audit_block(self):
        self.advance_to_green()
        with self.assertRaisesRegex(PipelineError, "NOT_READY: a mandatory scanner"):
            pl.security(self.ctx, scanner_error)
        self.assertEqual(self.state(), "GREEN_VERIFIED")
        pl.security(self.ctx, scanner_pass)
        pl.review(self.ctx, {"status": "FINDINGS", "detail": "1 finding", "findings": []})
        self.assertEqual(self.state(), "REWORK_REQUIRED")
        pl.implement(self.ctx, self.h.dev(GOOD + "\n# reviewed\n"))
        pl.green(self.ctx, OfflineExecutor())
        pl.security(self.ctx, scanner_pass)
        pl.review(self.ctx, {"status": "CLEAN", "detail": "ok"})
        with self.assertRaisesRegex(PipelineError, "malformed"):
            pl.audit(self.ctx, {"result": "APPROVE"})
        pl.audit(self.ctx, {"result": "BLOCK", "criteria": [], "findings": [{"id": "F-1"}], "uncertain": []})
        self.assertEqual(self.state(), "BLOCKED")

    def test_live_auditor_prompt_enumerates_the_exact_pass_criteria(self):
        self.advance_to_green()
        task = pl.review(self.ctx, {"status": "CLEAN", "detail": "synthetic",
                                    "candidate_sha": pl.security(self.ctx, scanner_pass).candidate_sha})
        criteria = sorted(item["id"] for item in self.ctx.spec["acceptance_criteria"])
        response = {"result": "PASS", "criteria": criteria, "findings": [], "uncertain": []}
        with patch.object(cloud, "_go", return_value=response) as inference:
            self.assertEqual(cloud._auditor(self.ctx, task), response)
            self.assertIn(canonical_bytes(response).decode(),
                          inference.call_args.args[2])
            inference.return_value = {**response, "criteria": criteria[:-1]}
            with self.assertRaisesRegex(StageFailure, "Auditor PASS lacks exact criteria"):
                cloud._auditor(self.ctx, task)

    def test_uncertain_audit_is_not_pass_and_stale_evidence_refused(self):
        self.advance_to_green()
        pl.security(self.ctx, scanner_pass)
        pl.review(self.ctx, {"status": "CLEAN", "detail": "ok"})
        pl.audit(self.ctx, {"result": "PASS", "criteria": [], "findings": [], "uncertain": ["race?"]})
        self.assertEqual(self.state(), "REWORK_REQUIRED")
        old = [e["record"] for e in self.h.book.evidence("SBX-0001-1").values() if e["record"]["kind"] == "green_tests"][0]
        pl.implement(self.ctx, self.h.dev(GOOD + "\n# v3\n"))
        with self.assertRaisesRegex(GovernanceError, "stale or foreign evidence|already|consumed"):
            engine = self.ctx.engine()
            engine.verify_green(pl._load(self.ctx), [old])

    def test_scope_change_requires_new_authorization(self):
        self.advance_to_green()
        spec2 = copy.deepcopy(self.h.spec)
        spec2["scope"]["write"].append("factory_pilot/extra.py")
        ctx2 = pl.Context(**{**self.ctx.__dict__, "spec": spec2, "log": []})
        with self.assertRaises(GovernanceError):
            pl.security(ctx2, scanner_pass)

    def test_write_once_artifacts(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        with self.assertRaisesRegex(PipelineError, "write-once"):
            pl._put_artifact(self.ctx, "authorization.json", {"forged": True})


    def test_blocking_shellcheck_fail_in_standard_profile_routes_to_rework(self):
        self.assertNotIn("lint", self.ctx.project["required_validations"])
        self.advance_to_green()
        cand = pl._load(self.ctx).candidate_sha
        task = pl.security(self.ctx, scanner_shellcheck_fail)
        self.assertEqual((task.state, task.rework_count, task.candidate_sha), ("REWORK_REQUIRED", 1, cand))
        self.assertFalse(any(stage == "SECURITY_VERIFIED" for stage, *_ in task.accepted))

    def test_mandatory_scanner_error_or_skip_still_blocks_without_rework(self):
        self.advance_to_green()
        for scan in (scanner_shellcheck_error, scanner_error):
            with self.assertRaisesRegex(PipelineError, "NOT_READY: a mandatory scanner"):
                pl.security(self.ctx, scan)
            self.assertEqual(self.state(), "GREEN_VERIFIED")
        self.assertEqual(pl._load(self.ctx).rework_count, 0)
        self.assertEqual(pl.security(self.ctx, scanner_pass).state, "SECURITY_VERIFIED")

    def test_shellcheck_fail_respects_rework_limit(self):
        self.advance_to_green()
        limit = self.ctx.project["max_rework"]
        for i in range(limit):
            self.assertEqual(pl.security(self.ctx, scanner_shellcheck_fail).state, "REWORK_REQUIRED")
            pl.implement(self.ctx, self.h.dev(GOOD + f"\n# lint fix {i}\n"))
            pl.green(self.ctx, OfflineExecutor())
        self.assertEqual(pl.security(self.ctx, scanner_shellcheck_fail).state, "BLOCKED")

    def test_engine_lint_evidence_only_as_fail_and_bound_to_candidate(self):
        self.advance_to_green()
        task = pl._load(self.ctx)
        sctx = {"spec_id": self.ctx.spec["spec_id"], "spec_digest": pl.digest(self.ctx.spec),
                "base_sha": self.ctx.spec["base_sha"], "candidate_sha": task.candidate_sha,
                "executor_identity": self.ctx.agent("executor"), "run": {**self.ctx.run, "job": "security"},
                "produced_at": self.ctx.clock()}
        from factory_security.scan import evidence_records
        def attested(recs):
            for rec in recs:
                self.ctx.book.add_evidence(self.ctx.task_id, rec, self.ctx.producer("security"))
            return recs
        recs = attested(evidence_records(*scanner_pass(None, None), sctx))
        with self.assertRaisesRegex(GovernanceError, "evidence for another stage"):
            self.ctx.engine().verify_security(task, recs)           # lint PASS never satisfies security
        fails = evidence_records(*scanner_shellcheck_fail(None, None), {**sctx, "candidate_sha": "f" * 40})
        with self.assertRaises(GovernanceError):
            self.ctx.engine().verify_security(task, attested([r for r in fails if r["kind"] == "lint"]))

class ChangesetTests(unittest.TestCase):
    def v(self, change, role="developer", **kw):
        return cs.validate(change, role=role, base_sha="0" * 40, write_scope=["src/**", "tests/**"],
                           protected=["**/AGENTS.md", ".github/**"], **kw)

    def test_valid(self):
        self.assertEqual(self.v(cs.make("developer", "0" * 40, {"src/a.py": "x = 1\n"})), [])

    def test_refusals(self):
        token = "gh" + "p_" + "A" * 36
        cases = [
            (cs.make("developer", "1" * 40, {"src/a.py": "x\n"}), "another base"),
            (cs.make("developer", "0" * 40, {"src/../a.py": "x\n"}), "unsafe path"),
            (cs.make("developer", "0" * 40, {"src/a.py": "def (:\n"}), "syntax error"),
            (cs.make("developer", "0" * 40, {"src/a.json": "{"}), "invalid JSON"),
            (cs.make("developer", "0" * 40, {"src/a.py": f"T = '{token}'\n"}), "looks like a secret"),
            (cs.make("developer", "0" * 40, {"src/AGENTS.md": "x\n"}), "protected by"),
            (cs.make("developer", "0" * 40, {"lib/a.py": "x = 1\n"}), "outside authorized write scope"),
            (cs.make("developer", "0" * 40, {f"src/f{i}.py": "x = 1\n" for i in range(25)}), "more than 20 paths"),
            (cs.make("developer", "0" * 40, {"src/a.py": "x = 1\n", "src/A.py": "y = 1\n"}), "case-colliding"),
            (cs.make("developer", "0" * 40, {"src/big.py": "#" * (300 * 1024)}), "larger than"),
        ]
        for change, msg in cases:
            with self.subTest(msg):
                self.assertTrue(any(msg in e for e in self.v(change)), self.v(change))
        link = cs.make("developer", "0" * 40, {"src/a.py": "x = 1\n"})
        link["files"][0]["mode"] = "120000"
        self.assertTrue(any("mode 100644" in e for e in self.v(link)))
        bad_hash = cs.make("developer", "0" * 40, {"src/a.py": "x = 1\n"})
        bad_hash["files"][0]["content"] = "x = 2\n"
        self.assertTrue(any("sha256 does not match" in e for e in self.v(bad_hash)))
        extra = cs.make("developer", "0" * 40, {"src/a.py": "x = 1\n"})
        extra["approved"] = True
        self.assertTrue(self.v(extra))

    def test_changeset_receipt_must_fit_durable_state_file(self):
        from factory_state.store import MAX_FILE
        files = {f"src/f{i}.txt": "x" * (256 * 1024) for i in range(4)}
        change = cs.make("developer", "0" * 40, files)
        self.assertEqual(sum(len(item["content"].encode()) for item in change["files"]), cs.MAX_TOTAL_BYTES)
        receipt_size = len(canonical_bytes({"status": "received", "response": change}) + b"\n")
        self.assertGreater(receipt_size, MAX_FILE)
        self.assertTrue(any("durable inference receipt exceeds" in error for error in self.v(change)))

    def test_git_hashes_match_real_git(self):
        files = {"README.md": b"# x\n", "src/pkg/a.py": b"x = 1\n", "src/b.py": b"", "tests/test_a.py": b"pass\n"}
        with tempfile.TemporaryDirectory() as t:
            env = {"GIT_AUTHOR_NAME": "Software Factory", "GIT_AUTHOR_EMAIL": "factory@invalid",
                   "GIT_COMMITTER_NAME": "Software Factory", "GIT_COMMITTER_EMAIL": "factory@invalid",
                   "GIT_AUTHOR_DATE": "1764241200 +0000", "GIT_COMMITTER_DATE": "1764241200 +0000",
                   "PATH": __import__("os").environ["PATH"]}
            subprocess.run(["git", "init", "-q", t], check=True)
            subprocess.run(["git", "-C", t, "config", "core.autocrlf", "false"], check=True)
            for p, d in files.items():
                (Path(t) / p).parent.mkdir(parents=True, exist_ok=True)
                (Path(t) / p).write_bytes(d)
            subprocess.run(["git", "-C", t, "add", "-A"], check=True)
            tree = subprocess.run(["git", "-C", t, "write-tree"], capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(cs.tree_sha(files), tree)
            parent = subprocess.run(["git", "-C", t, "commit-tree", tree, "-m", "root"], env=env,
                                    capture_output=True, text=True, check=True).stdout.strip()
            commit = subprocess.run(["git", "-C", t, "commit-tree", tree, "-p", parent, "-m", "msg"], env=env,
                                    capture_output=True, text=True, check=True).stdout.strip()
            self.assertEqual(cs.commit_sha(tree, parent, "msg\n", 1764241200), commit)


class ProviderTests(unittest.TestCase):
    def test_read_metadata_retries_remote_disconnect_but_provider_post_does_not(self):
        class Response:
            status = 200

            def __enter__(self):
                return self

            def __exit__(self, *_):
                return None

            def read(self, _limit):
                return b'{"ok":true}'

        reply = Response()
        with patch("factory_pipeline.providers.urllib.request.urlopen",
                   side_effect=[http.client.RemoteDisconnected("read lost"), reply]) as request, \
                patch("factory_pipeline.providers.time.sleep"):
            self.assertEqual(_http("GET", "https://opencode.ai/inference/go/v1/usage", "key"),
                             (200, {"ok": True}))
        self.assertEqual(request.call_count, 2)

        with patch("factory_pipeline.providers.urllib.request.urlopen",
                   side_effect=http.client.RemoteDisconnected("write outcome unknown")) as request:
            self.assertEqual(_http("POST", "https://opencode.ai/inference/go/openai/v1/chat/completions",
                                   "key", {"model": "mimo-v2.6-pro"}), (0, None))
        self.assertEqual(request.call_count, 1)

    """SIMULATED HTTP and GitHub responses following the recorded contracts."""

    def usage(self, pct, status="ok"):
        return {"usage": {w: {"status": status, "percent": pct, "resetsAt": "x"} for w in ("rolling", "weekly", "monthly")}}

    def test_mimo_requires_exact_catalog_entry_before_inference(self):
        calls = []
        model = load("project")["agents"]
        model = next(agent["model"] for agent in model if agent["role"] == "auditor")
        self.assertEqual(model, "mimo-v2.6-pro")
        for catalog in ({"data": None}, {"data": [{"id": "mimo-v2.6-flash"}]}, {"data": [{"id": model}]}):
            with self.subTest(catalog=catalog):
                calls.clear()

                def http(method, url, key, body=None, session=None, timeout=30):
                    calls.append(method)
                    if url.endswith("/usage"):
                        return 200, self.usage(84)
                    if url.endswith("/models"):
                        return 200, catalog
                    self.assertEqual(body["model"], model)
                    return 200, {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}

                client = OpenCodeGo("k" * 40, http=http)
                if catalog["data"] == [{"id": model}]:
                    client.chat(model, [], "test")
                    self.assertEqual(calls, ["GET", "GET", "POST"])
                else:
                    with self.assertRaisesRegex(PipelineError, "not listed"):
                        client.chat(model, [], "test")
                    self.assertEqual(calls, ["GET", "GET"])

    def test_opencode_gate_and_no_fallback(self):
        calls = []
        self.cap = None

        def http(method, url, key, body=None, session=None, timeout=30):
            calls.append(url)
            if url.endswith("/usage"):
                return 200, self.usage(self.pct)
            if url.endswith("/models"):
                return 200, {"data": [{"id": "deepseek-v4.1-flash"}]}
            self.assertEqual(body["max_tokens"], 384000 if self.cap is None else self.cap)
            return self.chat_status, {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}],
                                      "usage": {"prompt_tokens": 10, "completion_tokens": 2}}
        go = OpenCodeGo("k" * 40, http=http)
        self.pct, self.chat_status = 10, 200
        out = go.chat("deepseek-v4.1-flash", [{"role": "user", "content": "x"}], "ses_1")
        self.assertEqual(out["usage"]["input_tokens"], 10)
        self.cap = 4096
        capped = go.chat("deepseek-v4.1-flash", [], "ses_1", max_output_tokens=self.cap)
        self.assertEqual(capped["usage"]["input_tokens"], 10)
        self.cap = None
        self.pct = 85
        with self.assertRaisesRegex(PipelineError, "at or above the limit"):
            go.chat("deepseek-v4.1-flash", [], "ses_1")
        self.pct, self.chat_status = 10, 429
        n = len(calls)
        with self.assertRaisesRegex(PipelineError, "no fallback"):
            go.chat("deepseek-v4.1-flash", [], "ses_1")
        self.assertEqual(len(calls) - n, 3)                    # usage, models, one chat call; no retry elsewhere
        with self.assertRaisesRegex(PipelineError, "not listed"):
            go.chat("gpt-5", [], "ses_1")
        self.assertEqual(OpenCodeGo("k" * 40, http=http, max_percent=99).max_percent, 85)
        with self.assertRaises(PipelineError):
            OpenCodeGo("")

    def test_opencode_timeout_default_and_bounds(self):
        calls = []

        def http(method, url, key, body=None, session=None, timeout=30):
            calls.append(method)
            if url.endswith("/usage"):
                return 200, self.usage(10)
            if url.endswith("/models"):
                return 200, {"data": [{"id": "deepseek-v4.1-flash"}]}
            self.assertEqual(timeout, 300)
            return 200, {"choices": [{"finish_reason": "stop", "message": {"content": "{}"}}]}

        client = OpenCodeGo("k" * 40, http=http)
        client.chat("deepseek-v4.1-flash", [], "test")
        self.assertEqual(calls, ["GET", "GET", "POST"])
        for invalid in (0, 721, True, 300.0):
            with self.subTest(invalid=invalid):
                with self.assertRaises(StageFailure) as caught:
                    client.chat("deepseek-v4.1-flash", [], "test", request_timeout_seconds=invalid)
                self.assertEqual(caught.exception.diagnostic["code"], "request_timeout_invalid")
        self.assertEqual(calls, ["GET", "GET", "POST"])

    def test_claude_init_validation(self):
        ok = [{"type": "system", "subtype": "init", "apiKeySource": "none", "model": "claude-sonnet-5-5",
               "tools": ["Read", "Edit"], "mcp_servers": []}]
        self.assertEqual(validate_claude_init(ok), [])
        for change, msg in (({"apiKeySource": "ANTHROPIC_API_KEY"}, "OAuth"), ({"tools": ["Bash"]}, "outside the role"),
                            ({"mcp_servers": [{"name": "x"}]}, "MCP")):
            bad = [dict(ok[0], **change)]
            self.assertTrue(any(msg in e for e in validate_claude_init(bad)))
        self.assertEqual(validate_claude_init([]), ["no init message"])

    def test_codex_review_state(self):
        sha = "a" * 40
        bot = {"login": "chatgpt-codex-connector[bot]", "id": 199175422, "type": "Bot"}

        def comment(state_sha, status="completed", findings=False, user=bot, app="chatgpt-codex-connector"):
            body = ('<!-- codex-review-state:v1 {"code_review":{"commit_sha":"%s","has_any_findings":%s,'
                    '"has_unresolved_findings":%s,"status":"%s"}} -->' % (state_sha, str(findings).lower(),
                                                                       str(findings).lower(), status))
            return {"user": user, "performed_via_github_app": {"slug": app}, "updated_at": "2026-11-27T12:00:00Z",
                    "body": body}

        class Api:
            def __init__(self, comments):
                self.comments = comments

            def request(self, method, path, body=None):
                return (200, self.comments) if path.startswith("issues/") else (200, [])
        self.assertEqual(codex_review_state(Api([comment(sha)]), 1, sha)["status"], "CLEAN")
        self.assertEqual(codex_review_state(Api([comment(sha, findings=True)]), 1, sha)["status"], "FINDINGS")
        self.assertEqual(codex_review_state(Api([comment("b" * 40)]), 1, sha)["status"], "STALE")
        self.assertEqual(codex_review_state(Api([comment(sha, status="in_progress")]), 1, sha)["status"], "PENDING")
        self.assertEqual(codex_review_state(Api([]), 1, sha)["status"], "PENDING")
        impostor = {"login": "chatgpt-codex-connector[bot]", "id": 1, "type": "Bot"}
        self.assertEqual(codex_review_state(Api([comment(sha, user=impostor)]), 1, sha)["status"], "PENDING")
        human = {"login": OWNER, "id": 5, "type": "User"}
        self.assertEqual(codex_review_state(Api([comment(sha, user=human, app=None)]), 1, sha)["status"], "PENDING")

        rework = "b" * 40
        old = comment(sha)
        forged = {**comment(rework, app="example-owner-software-factory"), "updated_at": "2026-11-27T12:01:00Z"}
        running = {**comment(rework, status="in_progress"), "updated_at": "2026-11-27T12:02:00Z"}
        complete = {**comment(rework), "updated_at": "2026-11-27T12:03:00Z"}
        self.assertEqual(codex_review_state(Api([old, forged]), 1, rework)["status"], "STALE")
        self.assertEqual(codex_review_state(Api([old, forged, running]), 1, rework)["status"], "PENDING")
        self.assertEqual(codex_review_state(Api([old, forged, running, complete]), 1, rework)["status"], "CLEAN")
        self.assertEqual(codex_review_state(Api([old, forged, running, complete]), 1, sha)["status"], "STALE")

    def test_extract_json(self):
        self.assertEqual(extract_json('```json\n{"a": 1}\n```'), {"a": 1})
        self.assertEqual(extract_json('{"a": 1}'), {"a": 1})
        with self.assertRaises(PipelineError):
            extract_json('```json\n{"a": 1}\n```\n```json\n{"b": 2}\n```')


if __name__ == "__main__":
    unittest.main()
