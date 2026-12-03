"""Authorized Auditor recovery: strict contract, single-use binding, replay, revocation and concurrency."""

import copy
import hashlib
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from factory_governance.canonical import canonical_bytes, digest  # noqa: E402
from factory_pipeline import PipelineError, StageFailure, cloud, recovery  # noqa: E402
from factory_pipeline import pipeline as pl  # noqa: E402
from factory_pipeline.controller import advance  # noqa: E402
from factory_pipeline.providers import OpenCodeGo, structured_content, structured_mode  # noqa: E402
from factory_state import ConflictError, StateError  # noqa: E402
from factory_state.ledger import MAX_RECOVERIES, StateBook, recovery_call_key  # noqa: E402
from test_pipeline import NOW, OWNER, REPO, Harness, OfflineExecutor, scanner_pass  # noqa: E402

PASS = {"result": "PASS", "criteria": None, "findings": [], "uncertain": []}


class ListingGitHub:
    """Adds the issue comment listing to the simulated API."""

    def __init__(self, api):
        self.api, self.repository = api, api.repository

    def request(self, method, path, body=None):
        if method == "GET" and path.startswith("issues/") and path.endswith("/comments?per_page=100"):
            issue = int(path.split("/")[1])
            return 200, [{**copy.deepcopy(c), "id": int(cid)} for cid, c in sorted(self.api.comments.items())
                         if c["issue_url"].endswith(f"/issues/{issue}")]
        return self.api.request(method, path, body)


class RecoveryTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.ctx, self.book = self.h.ctx, self.h.book
        self.api = ListingGitHub(self.h.api)
        self.criteria = sorted(c["id"] for c in self.ctx.spec["acceptance_criteria"])
        self.good = {**PASS, "criteria": self.criteria}
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        ex = OfflineExecutor()
        pl.red(self.ctx, ex)
        pl.implement(self.ctx, self.h.dev())
        pl.green(self.ctx, ex)
        pl.security(self.ctx, scanner_pass)
        pl.review(self.ctx, {"status": "CLEAN", "detail": "synthetic"})
        self.assertEqual(pl._load(self.ctx).state, "REVIEWED")
        self.calls = []

    def tearDown(self):
        self.h.close()

    def test_recovery_cli_resolves_latest_invalid_successor(self):
        task = {"task": "immutable"}
        first = digest(task)[7:]
        second = "a" * 64
        receipts = {first: canonical_bytes({"status": "invalid"}),
                    second: canonical_bytes({"status": "invalid"})}
        links = {first: canonical_bytes({"call_key": second, "recovery_digest": "b" * 64,
                                         "invalid_receipt_sha256": hashlib.sha256(receipts[first]).hexdigest()})}
        key, raw = recovery.latest_invalid_call(task, receipts.__getitem__, links.get)
        self.assertEqual(key, second)
        self.assertEqual(raw, receipts[second])

    # ---- helpers ------------------------------------------------------------------

    def auditor(self, *responses):
        answers = iter(responses)

        def provider(task):
            response = next(answers)
            self.calls.append(self.ctx.call_key)
            with patch.object(cloud, "_go", return_value=response):
                return cloud._auditor(self.ctx, task)
        return provider

    def recover(self, invalid_key, receipt):
        registered = SimpleNamespace(owner=OWNER)
        with patch.object(cloud, "_failed_auditor_run", return_value=True):
            return cloud._audit_recovery(None, self.api, self.ctx, registered, "501", self.h.auth,
                                         invalid_key, receipt)

    def step(self, provider, recover=None):
        none = dict(tester=None, developer=None, executor=None, scanner=None, reviewer=None)
        return advance(self.ctx, **none, auditor=provider, auditor_accredited=True,
                       auditor_recovery=self.recover if recover is None else recover)

    def invalid(self, response=None):
        bad = response or {**self.good, "criteria": self.criteria[:-1]}
        with self.assertRaises(StageFailure) as failure:
            self.step(self.auditor(bad))
        self.assertEqual(failure.exception.diagnostic["code"], "auditor_pass_contract")
        self.calls.clear()
        return self.base_key(), failure.exception.diagnostic

    def base_key(self):
        return digest(pl.task_to_json(pl._load(self.ctx)))[7:]

    def raw(self, key):
        return self.book.store.snapshot().files[f"tasks/{self.ctx.task_id}/calls/{key}.json"]

    def post(self, invalid_key, comment_id="601", **changes):
        task = pl.task_to_json(pl._load(self.ctx))
        block = recovery.build(
            task_id=self.ctx.task_id, auth=self.h.auth, auth_digest=digest(self.h.auth), task=task,
            invalid_key=invalid_key, receipt_bytes=self.raw(invalid_key), failed_run={"id": "99", "attempt": 1},
            project=self.ctx.project, nonce=changes.pop("nonce", "R" * 32), issued_at="2026-11-27T11:30:00Z",
            expires_at="2026-11-28T09:00:00Z")
        block.update(changes)
        self.h.api.comments[comment_id] = {
            "issue_url": f"https://api.github.com/repos/{REPO}/issues/1", "user": {"login": OWNER, "type": "User"},
            "author_association": "OWNER", "performed_via_github_app": None,
            "created_at": "2026-11-27T11:30:00Z", "updated_at": "2026-11-27T11:30:00Z",
            "body": recovery.comment_body(block)}
        return block

    # ---- contract ---------------------------------------------------------------------

    def test_invalid_receipt_records_payload_free_violations(self):
        key, diagnostic = self.invalid({**self.good, "criteria": ["AC-1", "AC-1", 7], "uncertain": ["x"]})
        self.assertEqual(diagnostic["violations"], ["uncertain_not_empty", "criteria_non_string",
                                                    "criteria_duplicated",
                                                    *[f"criteria_missing:{c}" for c in self.criteria[1:]]])
        self.assertRegex(diagnostic["response_sha256"], "^[0-9a-f]{64}$")
        self.assertEqual(self.book.call_receipt(self.ctx.task_id, key)["diagnostic"], diagnostic)
        self.assertNotIn(b'"x"', self.raw(key))

    def test_strict_contract_still_refuses_extra_fields_and_reordered_lists_pass(self):
        self.assertEqual(cloud.auditor_violations({**self.good, "criteria": self.criteria[::-1]}, self.criteria), [])
        self.assertEqual(cloud.auditor_violations({**self.good, "note": "ok"}, self.criteria),
                         ["pass", "unexpected_fields"])
        self.assertEqual(cloud.auditor_violations({"result": "PASS"}, self.criteria),
                         ["schema", "criteria_not_list", "findings_not_list", "uncertain_not_list"])
        self.assertEqual(cloud.auditor_violations({**self.good, "result": "FAIL", "findings": [{}]}, self.criteria), [])

    def test_no_recovery_keeps_the_receipt_terminal_without_calling_the_auditor(self):
        key, _ = self.invalid()
        before = self.raw(key)
        with self.assertRaises(StageFailure) as failure:
            self.step(lambda task: self.fail("Auditor called without recovery"))
        self.assertEqual(failure.exception.diagnostic["code"], "auditor_pass_contract")
        self.assertEqual(self.raw(key), before)

    # ---- positive recovery ------------------------------------------------------------

    def test_authorized_recovery_is_an_independent_call_and_reaches_go(self):
        key, _ = self.invalid()
        before = self.raw(key)
        evidence_before = set(self.book.evidence(self.ctx.task_id))
        block = self.post(key)
        self.assertEqual(self.step(self.auditor(self.good)).state, "AUDITED")
        new_key = recovery_call_key(key, block["nonce"])
        self.assertEqual(self.calls, [new_key])
        self.assertNotEqual(new_key, key)
        self.assertEqual(self.raw(key), before)              # original invalid receipt preserved
        self.assertEqual(self.book.call_receipt(self.ctx.task_id, new_key),
                         {"status": "received", "response": self.good})
        self.assertTrue(evidence_before < set(self.book.evidence(self.ctx.task_id)))  # prior evidence reused
        events = [row["event"] for row in self.book.audit(self.ctx.task_id)]
        self.assertEqual(events[-3:], ["recovery_reserved", "evidence", "state"])
        self.assertEqual(self.step(lambda task: self.fail("no inference at verdict")).state, "GO")
        self.assertEqual(self.book.verify_audit(self.ctx.task_id), [])

    def test_lost_stage_commit_replays_the_recovered_response_without_a_second_call(self):
        key, _ = self.invalid()
        self.post(key)
        store, commit = self.book.store, self.book.store.commit

        def lose_finish(expected, changes, message):
            if message.startswith("factory: finish REVIEWED"):
                raise ConflictError("lost")
            return commit(expected, changes, message)

        with patch.object(store, "commit", side_effect=lose_finish), self.assertRaises(ConflictError):
            self.step(self.auditor(self.good))
        self.assertEqual(pl._load(self.ctx).state, "REVIEWED")
        self.assertEqual(self.step(lambda task: self.fail("duplicate Auditor call")).state, "AUDITED")
        self.assertEqual(len(self.calls), 1)

    def test_unknown_recovery_outcome_refuses_a_duplicate_call(self):
        key, _ = self.invalid()
        self.post(key)

        def lost(task):
            raise StageFailure("provider_timeout", "unknown", "lost")

        with self.assertRaises(StageFailure):
            self.step(lost)
        with self.assertRaises(StageFailure) as failure:
            self.step(lambda task: self.fail("duplicate Auditor call"))
        self.assertEqual(failure.exception.diagnostic["code"], "inference_reserved")

    def test_a_second_invalid_answer_needs_a_new_recovery_and_the_budget_is_capped(self):
        key, _ = self.invalid()
        self.post(key, nonce="R" * 32)
        bad = {**self.good, "findings": [{"kind": "tests", "criterion": None, "detail": "d"}]}
        with self.assertRaises(StageFailure):
            self.step(self.auditor(bad))
        second = recovery_call_key(key, "R" * 32)
        self.assertEqual(self.book.call_receipt(self.ctx.task_id, second)["status"], "invalid")
        with self.assertRaises(StageFailure):                 # first recovery is spent
            self.step(lambda task: self.fail("recovery reused"))
        self.post(second, comment_id="602", nonce="R" * 32)  # same nonce for the new receipt
        with self.assertRaises(StageFailure) as replay:
            self.step(lambda task: self.fail("nonce reused"))
        self.assertEqual(replay.exception.diagnostic["code"], "recovery_reservation")
        self.assertIn("recovery replay", str(replay.exception.__cause__))
        del self.h.api.comments["602"]
        self.post(second, comment_id="603", nonce="S" * 32)
        with self.assertRaises(StageFailure):
            self.step(self.auditor(bad))
        third = recovery_call_key(second, "S" * 32)
        self.post(third, comment_id="604", nonce="T" * 32)
        with self.assertRaises(StageFailure) as failure:
            self.step(lambda task: self.fail("recovery budget exceeded"))
        self.assertEqual(failure.exception.diagnostic["code"], "recovery_reservation")
        self.assertIn("recovery budget", str(failure.exception.__cause__))
        self.assertEqual(MAX_RECOVERIES, 2)

    # ---- negative bindings --------------------------------------------------------------

    def test_recovery_binding_refusals(self):
        key, _ = self.invalid()
        other = "0" * 64
        for changes, reason in (
            ({"candidate_sha": "a" * 40}, "candidate"), ({"tests_sha": "b" * 40}, "candidate"),
            ({"authorization_digest": "sha256:" + "c" * 64}, "authorization"),
            ({"policy_digest": "sha256:" + "d" * 64}, "policy"), ({"task_id": "SBX-0001-2"}, "task"),
            ({"invalid_receipt": {"key": key, "sha256": other, "code": "auditor_pass_contract"}}, "receipt"),
            ({"invalid_receipt": {"key": key, "sha256": hashlib_sha(self.raw(key)), "code": "auditor_schema"}},
             "receipt"),
            ({"budget": {**recovery.budget_of(self.ctx.project), "max_agent_invocations_per_task": 99}}, "budget"),
            ({"expires_at": "2026-11-28T10:00:01Z"}, "window"), ({"issued_at": "2026-11-27T12:00:01Z"}, "window"),
            ({"nonce": self.h.auth["nonce"]}, "nonce"),
        ):
            with self.subTest(reason=reason, changes=changes):
                self.post(key, **changes)
                with self.assertRaisesRegex(PipelineError, "binding refused") as refused:
                    self.step(lambda task: self.fail("unauthorized recovery"))
                self.assertIn(reason, refused.exception.errors)
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, key))

    def test_untrusted_run_edited_ambiguous_and_foreign_comments_are_refused(self):
        key, _ = self.invalid()
        self.post(key)
        with patch.object(cloud, "_failed_auditor_run", return_value=False), \
                self.assertRaisesRegex(PipelineError, "untrusted or non-failed run"):
            cloud._audit_recovery(None, self.api, self.ctx, SimpleNamespace(owner=OWNER), "501", self.h.auth,
                                  key, self.book.call_receipt(self.ctx.task_id, key))
        for field, value in (("updated_at", "2026-11-27T11:31:00Z"), ("author_association", "MEMBER"),
                             ("performed_via_github_app", {"slug": "x"}), ("user", {"login": "eve", "type": "User"})):
            with self.subTest(field=field):
                self.post(key)
                self.h.api.comments["601"][field] = value
                with self.assertRaises(StageFailure):         # no valid recovery: terminal receipt stands
                    self.step(lambda task: self.fail("forged recovery"))
        self.post(key)
        self.post(key, comment_id="602", nonce="S" * 32)
        with self.assertRaisesRegex(PipelineError, "ambiguous"):
            self.step(lambda task: self.fail("ambiguous recovery"))

    def test_recovery_withdrawn_between_discovery_and_call_is_refused(self):
        key, _ = self.invalid()
        self.post(key)
        with patch.object(recovery, "still_posted", return_value=False), \
                self.assertRaisesRegex(PipelineError, "changed or withdrawn"):
            self.step(lambda task: self.fail("withdrawn recovery"))

    def test_delegated_tasks_have_no_recovery_path(self):
        key, _ = self.invalid()
        self.post(key)
        delegated = {**self.h.auth, "authority": {"mechanism": "factory-delegation/v1", "attestation": "x"}}
        self.assertIsNone(cloud._audit_recovery(None, self.api, self.ctx, SimpleNamespace(owner=OWNER), "501",
                                                delegated, key, self.book.call_receipt(self.ctx.task_id, key)))

    # ---- ledger: revocation, replay, concurrency, budget ---------------------------------

    def reserve(self, book, key, block, **kwargs):
        return book.reserve_recovery(self.ctx.task_id, key, block, pl.task_to_json(pl._load(self.ctx)),
                                     self.h.auth, **kwargs)

    def test_revoked_recovery_or_task_authority_cannot_reserve(self):
        key, _ = self.invalid()
        block = self.post(key)
        self.book.revoke(block["nonce"], OWNER, "withdrawn")
        with self.assertRaisesRegex(StateError, "recovery authorization revoked"):
            self.reserve(self.book, key, block)
        block = self.post(key, nonce="S" * 32)
        self.book.revoke(self.h.auth["nonce"], OWNER, "cancel task")
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.reserve(self.book, key, block)

    def test_replayed_nonce_and_second_recovery_of_one_receipt_are_refused(self):
        key, _ = self.invalid()
        block = self.post(key)
        self.reserve(self.book, key, block)
        with self.assertRaisesRegex(StateError, "recovery replay"):
            self.reserve(self.book, key, block)
        with self.assertRaisesRegex(StateError, "already recovered"):
            self.reserve(self.book, key, {**block, "nonce": "S" * 32})

    def test_concurrent_recoveries_commit_exactly_one(self):
        key, _ = self.invalid()
        first, second = self.post(key), {**self.post(key, nonce="S" * 32)}
        rival = StateBook(self.book.store, self.book.repository, self.book.clock)
        store, commit = self.book.store, self.book.store.commit
        raced = []

        def interleave(expected, changes, message):
            if message.startswith("factory: reserve recovery") and not raced:
                raced.append(None)
                raced[0] = self.reserve(rival, key, second)     # rival wins the CAS first
            return commit(expected, changes, message)

        with patch.object(store, "commit", side_effect=interleave), \
                self.assertRaisesRegex(StateError, "already recovered"):
            self.reserve(self.book, key, first)
        self.assertEqual(self.book.recovered_call(self.ctx.task_id, key), raced[0])

    def test_recovery_respects_the_task_inference_budget(self):
        key, _ = self.invalid()
        block = self.post(key)
        calls = sum(name.startswith(f"tasks/{self.ctx.task_id}/calls/") for name in self.book.store.snapshot().files)
        with self.assertRaisesRegex(StateError, "inference budget exhausted"):
            self.reserve(self.book, key, block, limit=calls)
        self.reserve(self.book, key, block, limit=calls + 1)

    def test_recovery_requires_an_invalid_receipt_and_unexpired_window(self):
        key, _ = self.invalid()
        block = self.post(key)
        with self.assertRaisesRegex(StateError, "no invalid receipt"):
            self.reserve(self.book, "f" * 64, {**block, "invalid_receipt": {**block["invalid_receipt"],
                                                                            "key": "f" * 64}})
        late = StateBook(self.book.store, self.book.repository, lambda: "2026-11-28T09:00:00Z")
        with self.assertRaisesRegex(StateError, "not current"):
            self.reserve(late, key, block)


class RecoverySchemaTests(unittest.TestCase):
    def test_validate_refuses_malformed_blocks(self):
        good = {"schema_version": recovery.SCHEMA, "repository": REPO, "issue": 1, "task_id": "T", "stage": "auditor",
                "authorization_digest": "sha256:" + "a" * 64, "candidate_sha": "a" * 40, "tests_sha": "b" * 40,
                "invalid_receipt": {"key": "c" * 64, "sha256": "d" * 64, "code": "auditor_pass_contract"},
                "failed_run": {"id": "1", "attempt": 1},
                "budget": {"max_recovery_calls": 1, "max_agent_invocations_per_task": 12,
                           "max_minutes_per_run": 120, "max_runs_per_day": 20},
                "policy_digest": "sha256:" + "e" * 64, "nonce": "N" * 32,
                "issued_at": "2026-11-27T11:00:00Z", "expires_at": "2026-11-28T11:00:00Z"}
        self.assertEqual(recovery.validate(copy.deepcopy(good)), good)
        for changes in ({"stage": "developer"}, {"extra": 1}, {"nonce": "short"},
                        {"expires_at": "2026-11-28T11:00:01Z"}, {"expires_at": "2026-11-27T11:00:00Z"},
                        {"budget": {**good["budget"], "max_recovery_calls": 2}},
                        {"invalid_receipt": {**good["invalid_receipt"], "code": "provider_rejected"}},
                        {"failed_run": {"id": "1", "attempt": 0}}, {"candidate_sha": "A" * 40}):
            with self.subTest(changes=changes), self.assertRaises(PipelineError):
                recovery.validate({**copy.deepcopy(good), **changes})


class FailedRunProvenanceTests(unittest.TestCase):
    def core(self, conclusion="failure", step="failure", jobs=1):
        run = {"id": 99, "run_attempt": 1, "status": "completed", "conclusion": conclusion}
        job = {"name": "attempt_1 / auditor / attempt-1-auditor", "conclusion": "failure",
               "steps": [{"name": "Advance durable stage", "conclusion": step}]}

        class Core:
            def request(self, method, path, body=None):
                if path.endswith("/jobs?per_page=100"):
                    return 200, {"total_count": jobs, "jobs": [job] * jobs}
                return 200, run
        return Core()

    def test_only_a_trusted_failed_auditor_run_qualifies(self):
        with patch.object(cloud, "_trusted_controller_run", return_value=True):
            self.assertTrue(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100"))
            self.assertFalse(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "99"))
            self.assertFalse(cloud._failed_auditor_run(self.core(conclusion="success"), None, "501", "99", 1, "100"))
            self.assertFalse(cloud._failed_auditor_run(self.core(step="success"), None, "501", "99", 1, "100"))
            self.assertFalse(cloud._failed_auditor_run(self.core(jobs=2), None, "501", "99", 1, "100"))
        with patch.object(cloud, "_trusted_controller_run", return_value=False):
            self.assertFalse(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100"))


class StructuredOutputTests(unittest.TestCase):
    MIMO = {"id": "mimo-v2.6-pro", "limit": {"output": 131072},
            "capabilities": {"tools": {"supported": True}, "reasoning": {"supported": True}},
            "api": {"chat-completions": {"capabilities": {"tools": {"strict": True, "choice": ["auto"]}}}}}

    def test_mode_follows_declared_capabilities_only(self):
        self.assertEqual(structured_mode(self.MIMO), "strict_tool")
        self.assertEqual(structured_mode({**self.MIMO, "capabilities": {"structured_output": True}}), "json_schema")
        self.assertEqual(structured_mode({"id": "x"}), "none")
        self.assertEqual(structured_mode({**self.MIMO, "api": {}}), "none")

    def test_tool_call_content_is_exactly_one_call_to_the_declared_function(self):
        def call(name="submit_auditor_verdict", args='{"a":1}'):
            return {"type": "function", "function": {"name": name, "arguments": args}}
        name = "submit_auditor_verdict"
        self.assertEqual(structured_content("strict_tool", name, "tool_calls",
                                            {"content": "Submitting.", "tool_calls": [call()]}), '{"a":1}')
        self.assertEqual(structured_content("strict_tool", name, "stop", {"content": "{}"}), "{}")
        self.assertIsNone(structured_content("strict_tool", name, "tool_calls", {"tool_calls": [call(), call()]}))
        self.assertIsNone(structured_content("strict_tool", name, "tool_calls", {"tool_calls": [call("other")]}))
        self.assertIsNone(structured_content("strict_tool", name, "length", {"tool_calls": [call()]}))
        self.assertIsNone(structured_content("none", name, "tool_calls", {"tool_calls": [call()]}))

    def test_chat_sends_the_strict_schema_and_returns_tool_arguments(self):
        schema = cloud.auditor_schema(["AC-1"], {"tests"})
        sent = {}

        def http(method, url, key, body=None, session=None, timeout=30):
            if url.endswith("/usage"):
                return 200, {"usage": {w: {"status": "ok", "percent": 1} for w in ("rolling", "weekly", "monthly")}}
            if url.endswith("/models"):
                return 200, {"data": [self.MIMO]}
            sent.update(body=body, session=session)
            args = canonical_bytes({"result": "PASS", "criteria": ["AC-1"], "findings": [], "uncertain": []}).decode()
            return 200, {"choices": [{"finish_reason": "tool_calls", "message": {"content": None, "tool_calls": [
                {"type": "function", "function": {"name": "submit_auditor_verdict", "arguments": args}}]}}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 2}}

        reply = OpenCodeGo("k" * 32, http=http).chat("mimo-v2.6-pro", [], "s", schema=schema,
                                                       schema_name="submit_auditor_verdict")
        tool = sent["body"]["tools"][0]["function"]
        self.assertEqual((tool["strict"], tool["parameters"]), (True, schema))
        self.assertEqual(sent["body"]["tool_choice"], "auto")
        self.assertNotIn("response_format", sent["body"])
        self.assertEqual(reply["usage"]["structured"], "strict_tool")
        self.assertTrue(cloud._answer(reply["content"], "k" * 32)["result"] == "PASS")

    def test_schema_matches_the_contract(self):
        schema = cloud.auditor_schema(["AC-1", "AC-2"], {"tests", "review"})
        self.assertEqual(schema["required"], ["result", "criteria", "findings", "uncertain"])
        self.assertFalse(schema["additionalProperties"])
        self.assertEqual(schema["properties"]["criteria"]["items"]["enum"], ["AC-1", "AC-2"])


def hashlib_sha(data):
    import hashlib
    return hashlib.sha256(data).hexdigest()


if __name__ == "__main__":
    unittest.main()
