"""Owner-authorized Auditor recovery of a reserved call whose outcome is unknown (provider_timeout).

The original reservation stays byte-identical and consumed; it is never turned
into an invalid receipt and is never retried automatically. Only a direct,
unedited, single-use owner block bound to the reserved receipt, the candidate,
the original authorization, the budget and a trusted failed run and job of
this task admits one further, independent Auditor call.
"""

import copy
import sys
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

from factory_governance.canonical import digest  # noqa: E402
from factory_pipeline import PipelineError, StageFailure, cloud, recovery  # noqa: E402
from factory_pipeline import pipeline as pl  # noqa: E402
from factory_pipeline.controller import advance  # noqa: E402
from factory_state import StateError  # noqa: E402
from factory_state.ledger import MAX_RECOVERIES, StateBook, recovery_call_key  # noqa: E402
from test_pipeline import OWNER, REPO, OfflineExecutor, scanner_pass, Harness, NOW  # noqa: E402
from test_recovery import PASS, ListingGitHub  # noqa: E402

RESERVED = b'{"status":"reserved"}\n'
FAILED = {"id": "99", "attempt": 1, "job": "777"}


class UnknownOutcomeRecoveryTests(unittest.TestCase):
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
        self.ctx.runner = "attempt-1-auditor"
        self.calls, self.trusted = [], []

    def tearDown(self):
        self.h.close()

    # ---- helpers ------------------------------------------------------------------

    def auditor(self, *responses):
        answers = iter(responses)

        def provider(task):
            self.calls.append(self.ctx.call_key)
            response = next(answers)
            if isinstance(response, Exception):
                raise response
            with patch.object(cloud, "_go", return_value=response):
                return cloud._auditor(self.ctx, task)
        return provider

    def recover(self, key, receipt):
        def failed(core, registered, comment_id, run_id, attempt, current_run, job_id=None, runner=None):
            self.trusted.append((run_id, attempt, job_id, current_run, runner))
            return True
        with patch.object(cloud, "_failed_auditor_run", side_effect=failed):
            return cloud._audit_recovery(None, self.api, self.ctx, SimpleNamespace(owner=OWNER), "501",
                                         self.h.auth, key, receipt)

    def step(self, provider):
        none = dict(tester=None, developer=None, executor=None, scanner=None, reviewer=None)
        return advance(self.ctx, **none, auditor=provider, auditor_accredited=True, auditor_recovery=self.recover)

    def as_run(self, run_id):
        """The next stage executes as this hosted run, durably admitted for the task."""
        self.ctx.run = {"id": run_id, "attempt": 1}
        self.book.admit_run(self.ctx.task_id, run_id, 1, "2026-11-27", 20)

    def timeout(self, run_id="99"):
        """A run that reserves the current Auditor call and times out; later steps run as run 100."""
        self.as_run(run_id)
        with self.assertRaises(StageFailure) as failure:
            self.step(self.auditor(StageFailure("provider_timeout", "unknown", "lost")))
        self.assertEqual(failure.exception.diagnostic["outcome"], "unknown")
        self.calls.clear()
        self.as_run("100")
        key = digest(pl.task_to_json(pl._load(self.ctx)))[7:]
        self.assertEqual(self.raw(key), RESERVED)
        return key

    def raw(self, key):
        return self.book.store.snapshot().files[f"tasks/{self.ctx.task_id}/calls/{key}.json"]

    def files(self):
        return self.book.store.snapshot().files

    def post(self, key, comment_id="601", failed_run=None, code="provider_timeout", **changes):
        task = pl.task_to_json(pl._load(self.ctx))
        block = recovery.build(
            task_id=self.ctx.task_id, auth=self.h.auth, auth_digest=digest(self.h.auth), task=task,
            invalid_key=key, receipt_bytes=self.raw(key), failed_run=dict(failed_run or FAILED),
            project=self.ctx.project, nonce=changes.pop("nonce", "U" * 32), issued_at="2026-11-27T11:30:00Z",
            expires_at="2026-11-28T09:00:00Z", code=code)
        block.update(changes)
        self.h.api.comments[comment_id] = {
            "issue_url": f"https://api.github.com/repos/{REPO}/issues/1", "user": {"login": OWNER, "type": "User"},
            "author_association": "OWNER", "performed_via_github_app": None,
            "created_at": "2026-11-27T11:30:00Z", "updated_at": "2026-11-27T11:30:00Z",
            "body": recovery.comment_body(block)}
        return block

    def reserve(self, book, key, block, snapshot=None, **kwargs):
        return book.reserve_recovery(self.ctx.task_id, key, block,
                                     snapshot or pl.task_to_json(pl._load(self.ctx)), self.h.auth, **kwargs)

    # ---- RED before the change: a reserved call had no recovery path ----------------------

    def test_without_authorization_the_reserved_call_is_never_retried(self):
        key = self.timeout()
        for _ in range(2):
            with self.assertRaises(StageFailure) as failure:
                self.step(lambda task: self.fail("automatic retry of an unknown outcome"))
            self.assertEqual(failure.exception.diagnostic["code"], "inference_reserved")
        self.assertEqual(self.raw(key), RESERVED)
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, key))

    def test_authorized_recovery_completes_only_the_audit_and_keeps_the_reservation(self):
        key = self.timeout()
        accepted = list(pl._load(self.ctx).accepted)
        evidence = set(self.book.evidence(self.ctx.task_id))
        calls_before = sum(n.startswith(f"tasks/{self.ctx.task_id}/calls/") for n in self.files())
        block = self.post(key)
        self.assertIn("```factory-audit-recovery-unknown\n", self.h.api.comments["601"]["body"])
        self.assertEqual(self.step(self.auditor(self.good)).state, "AUDITED")
        new_key = recovery_call_key(key, block["nonce"])
        self.assertEqual(self.calls, [new_key])
        self.assertEqual(self.trusted, [("99", 1, "777", "100", "attempt-1-auditor")])
        self.assertEqual(self.raw(key), RESERVED)                       # consumed, outcome still unknown
        self.assertEqual(self.book.call_receipt(self.ctx.task_id, new_key),
                         {"status": "received", "response": self.good})
        self.assertEqual(sum(n.startswith(f"tasks/{self.ctx.task_id}/calls/") for n in self.files()),
                         calls_before + 1)                              # one additional inference counted
        self.assertEqual(list(pl._load(self.ctx).accepted)[:len(accepted)], accepted)
        self.assertTrue(evidence < set(self.book.evidence(self.ctx.task_id)))
        events = [row["event"] for row in self.book.audit(self.ctx.task_id)]
        self.assertEqual(events[-3:], ["unknown_recovery_reserved", "evidence", "state"])
        self.assertEqual(self.step(lambda task: self.fail("no inference at verdict")).state, "GO")
        self.assertEqual(self.book.verify_audit(self.ctx.task_id), [])

    # ---- schema separation --------------------------------------------------------------

    def test_an_invalid_receipt_block_cannot_recover_a_reserved_call(self):
        key = self.timeout()
        block = self.post(key)
        legacy = {k: v for k, v in block.items() if k != "reserved_receipt"}
        legacy.update(schema_version=recovery.SCHEMA,
                      invalid_receipt={**block["reserved_receipt"], "code": "auditor_schema"},
                      failed_run={"id": "99", "attempt": 1})
        self.h.api.comments["601"]["body"] = recovery.comment_body(legacy)
        with self.assertRaises(StageFailure) as failure:
            self.step(lambda task: self.fail("cross-schema recovery"))
        self.assertEqual(failure.exception.diagnostic["code"], "inference_reserved")
        with self.assertRaisesRegex(StateError, "no invalid receipt"):
            self.reserve(self.book, key, legacy)

    def test_unknown_blocks_never_recover_an_invalid_receipt(self):
        with self.assertRaises(StageFailure):
            self.step(self.auditor({**self.good, "criteria": self.criteria[:-1]}))
        key = digest(pl.task_to_json(pl._load(self.ctx)))[7:]
        self.assertEqual(self.book.call_receipt(self.ctx.task_id, key)["status"], "invalid")
        with self.assertRaisesRegex(PipelineError, "reserved receipt"):
            self.post(key)                                   # build refuses non-reserved bytes
        forged = {"schema_version": recovery.UNKNOWN_SCHEMA, "repository": REPO, "issue": 1,
                  "task_id": self.ctx.task_id, "stage": "auditor",
                  "authorization_digest": digest(self.h.auth),
                  "candidate_sha": pl._load(self.ctx).candidate_sha, "tests_sha": pl._load(self.ctx).tests_sha,
                  "reserved_receipt": {"key": key, "sha256": "0" * 64, "code": "provider_timeout"},
                  "failed_run": FAILED, "budget": recovery.budget_of(self.ctx.project),
                  "policy_digest": self.h.auth["policy_digest"], "nonce": "U" * 32,
                  "issued_at": "2026-11-27T11:30:00Z", "expires_at": "2026-11-28T09:00:00Z"}
        with self.assertRaisesRegex(StateError, "no reserved receipt"):
            self.reserve(self.book, key, forged)

    # ---- adversarial bindings -----------------------------------------------------------

    def test_binding_refusals(self):
        key = self.timeout()
        for changes, reason in (
            ({"candidate_sha": "a" * 40}, "candidate"), ({"tests_sha": "b" * 40}, "candidate"),
            ({"authorization_digest": "sha256:" + "c" * 64}, "authorization"),
            ({"policy_digest": "sha256:" + "d" * 64}, "policy"), ({"task_id": "SBX-0001-2"}, "task"),
            ({"reserved_receipt": {"key": key, "sha256": "0" * 64, "code": "provider_timeout"}}, "receipt"),
            ({"budget": {**recovery.budget_of(self.ctx.project), "max_agent_invocations_per_task": 99}}, "budget"),
            ({"expires_at": "2026-11-28T10:00:01Z"}, "window"), ({"issued_at": "2026-11-27T12:00:01Z"}, "window"),
            ({"nonce": self.h.auth["nonce"]}, "nonce"),
        ):
            with self.subTest(reason=reason):
                self.post(key, **changes)
                with self.assertRaisesRegex(PipelineError, "binding refused") as refused:
                    self.step(lambda task: self.fail("unauthorized recovery"))
                self.assertIn(reason, refused.exception.errors)
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, key))
        self.assertEqual(self.raw(key), RESERVED)

    def test_failed_run_must_be_admitted_for_this_task_and_trusted(self):
        key = self.timeout()
        self.post(key, failed_run={"id": "98", "attempt": 1, "job": "777"})
        with self.assertRaisesRegex(PipelineError, "not bound to this reservation"):
            self.step(lambda task: self.fail("run of another task"))
        self.post(key)
        with patch.object(cloud, "_failed_auditor_run", return_value=False), \
                self.assertRaisesRegex(PipelineError, "untrusted or non-failed run"):
            cloud._audit_recovery(None, self.api, self.ctx, SimpleNamespace(owner=OWNER), "501", self.h.auth,
                                  key, self.book.call_receipt(self.ctx.task_id, key))
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, key))

    def test_edited_foreign_and_ambiguous_comments_are_refused(self):
        key = self.timeout()
        for field, value in (("updated_at", "2026-11-27T11:31:00Z"), ("author_association", "MEMBER"),
                             ("performed_via_github_app", {"slug": "x"}), ("user", {"login": "eve", "type": "User"})):
            with self.subTest(field=field):
                self.post(key)
                self.h.api.comments["601"][field] = value
                with self.assertRaises(StageFailure) as failure:
                    self.step(lambda task: self.fail("forged recovery"))
                self.assertEqual(failure.exception.diagnostic["code"], "inference_reserved")
        self.post(key)
        self.post(key, comment_id="602", nonce="V" * 32)
        with self.assertRaisesRegex(PipelineError, "ambiguous"):
            self.step(lambda task: self.fail("ambiguous recovery"))

    def test_withdrawn_between_discovery_and_call_is_refused(self):
        key = self.timeout()
        self.post(key)
        with patch.object(recovery, "still_posted", return_value=False), \
                self.assertRaisesRegex(PipelineError, "changed or withdrawn"):
            self.step(lambda task: self.fail("withdrawn recovery"))

    # ---- task authority: revoked, cancelled, modified, expired ------------------------------

    def test_revoked_cancelled_modified_or_expired_task_cannot_reserve(self):
        key = self.timeout()
        block = self.post(key)
        snapshot = pl.task_to_json(pl._load(self.ctx))
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.reserve(self.book, key, block, snapshot={**snapshot, "rework_count": 1})       # modified
        late = StateBook(self.book.store, self.book.repository, lambda: "2026-11-28T10:00:00Z")
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.reserve(late, key, block)                                                   # expired
        self.book.revoke(block["nonce"], OWNER, "withdrawn")
        with self.assertRaisesRegex(StateError, "recovery authorization revoked"):
            self.reserve(self.book, key, block)
        block = self.post(key, nonce="V" * 32)
        self.book.revoke(self.h.auth["nonce"], OWNER, "cancel task")                         # cancelled
        self.book.release(self.ctx.task_id, "CANCELLED")
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.reserve(self.book, key, block)
        self.assertEqual(self.raw(key), RESERVED)

    # ---- duplicates and concurrency ------------------------------------------------------

    def test_replayed_nonce_and_second_recovery_of_one_reservation_are_refused(self):
        key = self.timeout()
        block = self.post(key)
        self.reserve(self.book, key, block)
        with self.assertRaisesRegex(StateError, "recovery replay"):
            self.reserve(self.book, key, block)
        with self.assertRaisesRegex(StateError, "already recovered"):
            self.reserve(self.book, key, {**block, "nonce": "V" * 32})

    def test_concurrent_recoveries_commit_exactly_one(self):
        key = self.timeout()
        first, second = self.post(key), self.post(key, comment_id="602", nonce="V" * 32)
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
        self.assertEqual(self.raw(key), RESERVED)

    def test_a_late_answer_to_the_superseded_reservation_cannot_be_recorded(self):
        key = self.timeout()
        block = self.post(key)
        snapshot = pl.task_to_json(pl._load(self.ctx))
        self.reserve(self.book, key, block)
        with self.assertRaisesRegex(StateError, "superseded"):
            self.book.record_call(self.ctx.task_id, key, snapshot, self.h.auth, self.good)
        self.assertEqual(self.raw(key), RESERVED)

    def test_recovery_counts_against_the_task_inference_budget(self):
        key = self.timeout()
        block = self.post(key)
        calls = sum(n.startswith(f"tasks/{self.ctx.task_id}/calls/") for n in self.files())
        with self.assertRaisesRegex(StateError, "inference budget exhausted"):
            self.reserve(self.book, key, block, limit=calls)
        self.reserve(self.book, key, block, limit=calls + 1)

    def test_a_second_timeout_needs_a_new_authorization_and_the_cap_is_shared(self):
        key = self.timeout()
        self.post(key)
        self.as_run("105")
        with self.assertRaises(StageFailure):
            self.step(self.auditor(StageFailure("provider_timeout", "unknown", "lost again")))
        self.as_run("100")
        second = recovery_call_key(key, "U" * 32)
        self.assertEqual(self.raw(second), RESERVED)
        self.calls.clear()
        with self.assertRaises(StageFailure) as failure:                 # spent recovery is not reused
            self.step(lambda task: self.fail("recovery reused"))
        self.assertEqual(failure.exception.diagnostic["code"], "inference_reserved")
        self.post(second, comment_id="602", nonce="V" * 32, failed_run={"id": "105", "attempt": 1, "job": "778"})
        self.as_run("106")
        with self.assertRaises(StageFailure):
            self.step(self.auditor(StageFailure("provider_timeout", "unknown", "third")))
        self.as_run("100")
        third = recovery_call_key(second, "V" * 32)
        self.post(third, comment_id="603", nonce="W" * 32, failed_run={"id": "106", "attempt": 1, "job": "779"})
        with self.assertRaises(StageFailure) as capped:
            self.step(lambda task: self.fail("recovery cap exceeded"))
        self.assertEqual(capped.exception.diagnostic["code"], "recovery_reservation")
        self.assertIn("recovery budget", str(capped.exception.__cause__))
        self.assertEqual(MAX_RECOVERIES, 2)
        for item in (key, second, third):
            self.assertEqual(self.raw(item), RESERVED)

    # ---- regression: the diagnostic is bound to the reserving run, job and reservation -----

    def test_an_earlier_failed_run_cannot_recover_a_later_reservation(self):
        key = self.timeout("99")
        self.post(key)
        self.as_run("105")
        with self.assertRaises(StageFailure):
            self.step(self.auditor(StageFailure("provider_timeout", "unknown", "lost again")))
        self.as_run("100")
        second = recovery_call_key(key, "U" * 32)
        self.assertEqual(self.book.unknown_outcome(self.ctx.task_id, second)["run"],
                         {"id": "105", "attempt": 1, "runner": "attempt-1-auditor"})
        self.calls.clear()
        self.post(second, comment_id="602", nonce="V" * 32)                     # reuses run 99 / job 777
        with self.assertRaisesRegex(PipelineError, "not bound to this reservation"):
            self.step(lambda task: self.fail("earlier run reused"))
        block = self.h.api.comments.pop("602")
        self.assertIn('"id":"99"', block["body"])
        with self.assertRaisesRegex(StateError, "not bound to the authorized run"):
            self.reserve(self.book, second, recovery.validate(
                recovery.load_strict(recovery.UNKNOWN_BLOCK.findall(block["body"])[0]), "unknown"))
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, second))
        self.post(second, comment_id="603", nonce="V" * 32, failed_run={"id": "105", "attempt": 1, "job": "778"})
        self.assertEqual(self.step(self.auditor(self.good)).state, "AUDITED")
        self.assertEqual(self.calls, [recovery_call_key(second, "V" * 32)])

    def test_a_run_that_only_refused_cannot_be_cited(self):
        key = self.timeout("99")
        self.as_run("101")
        with self.assertRaises(StageFailure) as refused:          # Auditor job fails without any call
            self.step(lambda task: self.fail("automatic retry"))
        self.assertEqual(refused.exception.diagnostic["code"], "inference_reserved")
        self.as_run("100")
        self.post(key, failed_run={"id": "101", "attempt": 1, "job": "780"})
        with self.assertRaisesRegex(PipelineError, "not bound to this reservation"):
            self.step(lambda task: self.fail("refusing run cited"))
        self.assertIsNone(self.book.recovered_call(self.ctx.task_id, key))

    def test_without_a_durable_unknown_outcome_the_reservation_is_not_recoverable(self):
        self.as_run("99")
        with patch.object(StateBook, "record_unknown_outcome", side_effect=StateError("lost")), \
                self.assertRaises(StageFailure) as failure:
            self.step(self.auditor(StageFailure("provider_timeout", "unknown", "lost")))
        self.assertEqual(failure.exception.diagnostic["code"], "provider_timeout")   # original error kept
        self.as_run("100")
        key = digest(pl.task_to_json(pl._load(self.ctx)))[7:]
        self.assertIsNone(self.book.unknown_outcome(self.ctx.task_id, key))
        self.calls.clear()
        self.post(key)
        with self.assertRaisesRegex(PipelineError, "not bound to this reservation"):
            self.step(lambda task: self.fail("unbound diagnostic"))
        self.assertEqual(self.raw(key), RESERVED)

    def test_the_unknown_outcome_record_is_written_once_by_the_reserving_run(self):
        key = self.timeout("99")
        outcome = self.book.unknown_outcome(self.ctx.task_id, key)
        self.assertEqual(outcome, {"code": "provider_timeout", "outcome": "unknown",
                                   "run": {"id": "99", "attempt": 1, "runner": "attempt-1-auditor"}})
        snapshot = pl.task_to_json(pl._load(self.ctx))
        diagnostic = {"code": "provider_timeout", "outcome": "unknown", "stage": "auditor"}
        for run, reason in (({"id": "99", "attempt": 1, "runner": "attempt-1-auditor"}, "already recorded"),
                            ({"id": "105", "attempt": 1, "runner": "attempt-1-auditor"}, "already recorded")):
            with self.subTest(run=run), self.assertRaisesRegex(StateError, reason):
                self.book.record_unknown_outcome(self.ctx.task_id, key, snapshot, self.h.auth, diagnostic, run)
        with self.assertRaisesRegex(StateError, "reserved by another run"):
            self.book.record_unknown_outcome(self.ctx.task_id, "e" * 64, snapshot, self.h.auth, diagnostic,
                                             {"id": "99", "attempt": 1, "runner": "attempt-1-auditor"})
        with self.assertRaisesRegex(StateError, "outcome unknown"):
            self.book.record_unknown_outcome(self.ctx.task_id, key, snapshot, self.h.auth,
                                             {**diagnostic, "outcome": "invalid"},
                                             {"id": "99", "attempt": 1, "runner": "attempt-1-auditor"})

    def test_failed_run_and_code_must_match_the_durable_outcome_in_the_ledger(self):
        key = self.timeout("99")
        block = self.post(key)
        for run in ({"id": "98", "attempt": 1, "job": "777"}, {"id": "99", "attempt": 2, "job": "777"}):
            with self.subTest(run=run), self.assertRaisesRegex(StateError, "not bound to the authorized run"):
                self.reserve(self.book, key, {**block, "failed_run": run})
        self.reserve(self.book, key, block)

    # ---- operator CLI helpers --------------------------------------------------------------

    def test_cli_resolves_the_reserved_call_and_builds_the_unknown_block(self):
        key = self.timeout()
        files = self.files()
        task = pl.task_to_json(pl._load(self.ctx))
        prefix = f"tasks/{self.ctx.task_id}/"
        found, raw = recovery.latest_invalid_call(task, lambda k: files[f"{prefix}calls/{k}.json"],
                                                  lambda k: files.get(f"{prefix}recoveries/{k}.json"))
        self.assertEqual((found, raw), (key, RESERVED))
        block = self.post(key)
        self.assertEqual(recovery.validate(copy.deepcopy(block), "unknown"), block)
        self.assertEqual(block["reserved_receipt"]["code"], "provider_timeout")


class UnknownSchemaTests(unittest.TestCase):
    GOOD = {"schema_version": "factory.audit-recovery-unknown/v1", "repository": REPO, "issue": 1, "task_id": "T",
            "stage": "auditor", "authorization_digest": "sha256:" + "a" * 64, "candidate_sha": "a" * 40,
            "tests_sha": "b" * 40, "reserved_receipt": {"key": "c" * 64, "sha256": "d" * 64, "code": "provider_timeout"},
            "failed_run": {"id": "1", "attempt": 1, "job": "2"},
            "budget": {"max_recovery_calls": 1, "max_agent_invocations_per_task": 12,
                       "max_minutes_per_run": 120, "max_runs_per_day": 20},
            "policy_digest": "sha256:" + "e" * 64, "nonce": "N" * 32,
            "issued_at": "2026-11-27T11:00:00Z", "expires_at": "2026-11-28T11:00:00Z"}

    def test_validate_refuses_malformed_unknown_blocks(self):
        good = self.GOOD
        self.assertEqual(recovery.validate(copy.deepcopy(good), "unknown"), good)
        with self.assertRaises(PipelineError):
            recovery.validate(copy.deepcopy(good))                       # never accepted as an invalid-receipt block
        for changes in ({"failed_run": {"id": "1", "attempt": 1}}, {"failed_run": {"id": "1", "attempt": 1, "job": "0"}},
                        {"reserved_receipt": {**good["reserved_receipt"], "code": "provider_http"}},
                        {"reserved_receipt": {**good["reserved_receipt"], "code": "auditor_schema"}},
                        {"budget": {**good["budget"], "max_recovery_calls": 2}}, {"stage": "developer"},
                        {"schema_version": recovery.SCHEMA}, {"extra": 1}, {"expires_at": "2026-11-28T11:00:01Z"}):
            with self.subTest(changes=changes), self.assertRaises(PipelineError):
                recovery.validate({**copy.deepcopy(good), **changes}, "unknown")

    def test_fences_do_not_overlap(self):
        body = recovery.comment_body(self.GOOD)
        self.assertEqual(recovery.BLOCK.findall(body), [])
        self.assertEqual(len(recovery.UNKNOWN_BLOCK.findall(body)), 1)


class FailedAuditorJobTests(unittest.TestCase):
    def core(self, job_id=777):
        run = {"id": 99, "run_attempt": 1, "status": "completed", "conclusion": "failure"}
        job = {"id": job_id, "name": "auditor / attempt-2-auditor", "conclusion": "failure",
               "steps": [{"name": "Advance durable stage", "conclusion": "failure"}]}

        class Core:
            def request(self, method, path, body=None):
                return 200, ({"total_count": 1, "jobs": [job]} if path.endswith("/jobs?per_page=100") else run)
        return Core()

    def test_the_named_job_must_be_the_failed_auditor_job(self):
        with patch.object(cloud, "_trusted_controller_run", return_value=True):
            self.assertTrue(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100", "777"))
            self.assertFalse(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100", "778"))
            self.assertTrue(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100"))
            self.assertTrue(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100", "777",
                                                      "attempt-2-auditor"))
            self.assertFalse(cloud._failed_auditor_run(self.core(), None, "501", "99", 1, "100", "777",
                                                       "attempt-1-auditor"))


class AuditorTimeoutTests(unittest.TestCase):
    def test_auditor_request_uses_the_documented_bounded_timeout(self):
        self.assertEqual(cloud.AUDITOR_REQUEST_TIMEOUT_SECONDS, 600)
        self.assertLessEqual(cloud.AUDITOR_REQUEST_TIMEOUT_SECONDS, 720)


if __name__ == "__main__":
    unittest.main()
