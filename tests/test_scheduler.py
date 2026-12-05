"""v1.1.0 Task Scheduler and batch authorization.

Queue validation, eligible-task selection (priorities, dependencies, merges,
scope independence, stop conditions), the once-only dispatch reservation and
claim in the durable ledger, and the closed task set of a batch grant.
"""
import copy
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from factory_governance import GovernanceError  # noqa: E402
from factory_governance.delegation import check_delegated_spec, spec_content_digest, validate_delegation  # noqa: E402
from factory_pipeline import PipelineError  # noqa: E402
from factory_pipeline.scheduler import select, validate_queue  # noqa: E402
from factory_state import StateError  # noqa: E402
from factory_state.ledger import StateBook  # noqa: E402
from test_pipeline import Harness  # noqa: E402


def queue(*rows, paused=False):
    return {"schema_version": "factory.queue/v1", "grant_comment_id": "900", "paused": paused,
            "tasks": [{"spec_key": key, "priority": prio, "after": list(after)} for key, prio, after in rows]}


SCOPES = {"a": ["src/a.ts"], "b": ["src/b.ts"], "c": ["src/**"], "d": ["lib/d.ts"]}


class QueueTests(unittest.TestCase):
    def test_valid_queue(self):
        validate_queue(queue(("a", 1, ()), ("b", 2, ("a",))))

    def test_invalid_queues(self):
        for bad in (queue(("a", 1, ("a",))), queue(("a", 1, ("b",)), ("b", 1, ("a",))),
                    queue(("a", 1, ("zz",))), queue(("a", 1, ()), ("a", 2, ())), queue(("A", 1, ())),
                    queue(("a", 1000, ())), {**queue(("a", 1, ())), "extra": 1},
                    {**queue(("a", 1, ())), "grant_comment_id": "x"}, {**queue(("a", 1, ())), "tasks": []}):
            with self.subTest(bad=bad), self.assertRaises(PipelineError):
                validate_queue(bad)


class SelectionTests(unittest.TestCase):
    def pick(self, q, states=None, merged=(), active=False):
        return select(q, states or {}, set(merged), SCOPES, active)

    def test_priority_then_queue_order(self):
        q = queue(("b", 2, ()), ("a", 1, ()), ("d", 1, ()))
        self.assertEqual(self.pick(q), ("start", "a"))

    def test_dependencies_wait_for_a_human_merge(self):
        q = queue(("a", 1, ()), ("b", 2, ("a",)))
        self.assertEqual(self.pick(q, {"a": "READY_FOR_MERGE"}), ("waiting", None))
        self.assertEqual(self.pick(q, {"a": "READY_FOR_MERGE"}, merged={"a"}), ("start", "b"))

    def test_independent_tasks_run_while_others_await_merge(self):
        q = queue(("a", 1, ()), ("b", 2, ()), ("c", 3, ()), ("d", 4, ()))
        self.assertEqual(self.pick(q, {"a": "READY_FOR_MERGE"}), ("start", "b"))
        # c's scope src/** may overlap a pending src/a.ts merge: skipped; d is independent.
        self.assertEqual(self.pick(q, {"a": "READY_FOR_MERGE", "b": "READY_FOR_MERGE"}), ("start", "d"))

    def test_stop_conditions(self):
        q = queue(("a", 1, ()), ("b", 2, ()))
        self.assertEqual(self.pick(q, paused=None) if False else self.pick(queue(("a", 1, ()), paused=True)),
                         ("paused", None))
        self.assertEqual(self.pick(q, {"a": "BLOCKED"}), ("stopped", None))
        self.assertEqual(self.pick(q, active=True), ("busy", None))
        self.assertEqual(self.pick(q, {"a": "CANCELLED", "b": "READY_FOR_MERGE"}, merged={"b"}), ("done", None))
        self.assertEqual(self.pick(q, {"a": "GO", "b": "REWORK_REQUIRED"}), ("waiting", None))

    def test_a_started_task_is_never_restarted(self):
        q = queue(("a", 1, ()))
        for state in ("AUTHORIZED", "REWORK_REQUIRED", "READY_FOR_MERGE", "CANCELLED"):
            with self.subTest(state=state):
                self.assertNotEqual(self.pick(q, {"a": state})[0], "start")


class DispatchLedgerTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        self.book = self.h.book
        self.grant = "sha256:" + "a" * 64

    def test_reservation_and_claim_happen_once(self):
        self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "100")
        with self.assertRaisesRegex(StateError, "already reserved"):
            self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "101")
        self.book.claim_dispatch("SBX-0001-900", "email-normalization", self.grant, "200", "100")
        self.book.claim_dispatch("SBX-0001-900", "email-normalization", self.grant, "200", "100")  # idempotent
        self.assertEqual(self.book.continuation_runs("SBX-0001-900"), frozenset({"200"}))
        with self.assertRaisesRegex(StateError, "continuation replay"):
            self.book.claim_dispatch("SBX-0001-900", "email-normalization", self.grant, "201", "100")
        with self.assertRaisesRegex(StateError, "already reserved"):
            self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "102")

    def test_claims_must_match_the_reservation(self):
        with self.assertRaisesRegex(StateError, "no scheduler reservation"):
            self.book.claim_dispatch("SBX-0001-900", "email-normalization", self.grant, "200", "100")
        self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "100")
        for args in (("other-key", self.grant, "200", "100"), ("email-normalization", "sha256:" + "b" * 64, "200", "100"),
                     ("email-normalization", self.grant, "200", "999")):
            with self.subTest(args=args), self.assertRaisesRegex(StateError, "differs"):
                self.book.claim_dispatch("SBX-0001-900", *args)

    def test_no_dispatch_while_a_task_is_active_and_stale_reservations_expire(self):
        self.book.reserve("N" * 32, "SBX-0001-1", "sha256:" + "c" * 64)
        with self.assertRaisesRegex(StateError, "another task is active"):
            self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "100")
        self.book.release("SBX-0001-1", "READY_FOR_MERGE")
        self.book.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "100")
        later = StateBook(self.book.store, self.book.repository, lambda: "2026-11-27T13:30:00Z")
        later.reserve_dispatch("SBX-0001-900", "email-normalization", self.grant, "101")   # never claimed
        with self.assertRaisesRegex(StateError, "invalid dispatch"):
            later.reserve_dispatch("../x", "email-normalization", self.grant, "101")


class BatchGrantTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        project, spec = self.h.project, self.h.spec
        from factory_governance.canonical import digest
        from factory_governance.policy import policy_digest
        self.now = __import__("factory_governance.authorization", fromlist=["parse_time"]).parse_time(
            "2026-11-27T12:00:00Z")
        self.grant = {
            "schema_version": "factory.delegation/v1", "owner": project["human_approval"]["approvers"][0],
            "repository": project["repository"], "branch": project["authorized_branch"],
            "project_digest": digest(project), "policy_digest": policy_digest(), "nonce": "B" * 32,
            "issued_at": "2026-11-27T11:00:00Z", "expires_at": "2026-12-04T11:00:00Z",
            "operations": ["generate_tests", "implement", "verify", "review", "audit", "publish_branch"],
            "write_scope": list(spec["scope"]["write"]),
            "budget": {"max_tasks": 2, "max_agent_invocations_per_task": 12, "max_minutes_per_run": 120,
                       "max_runs_per_day": 20},
            "specs": [{"spec_id": spec["spec_id"], "content_digest": spec_content_digest(spec)}], "issue": 7}

    def check(self, grant=None, spec=None):
        return check_delegated_spec(grant or self.grant, self.h.project, spec or self.h.spec, now=self.now,
                                    operations=tuple(self.grant["operations"]))

    def test_listed_spec_is_admitted_even_after_a_base_change(self):
        self.check()
        rebased = {**self.h.spec, "base_sha": "f" * 40}
        self.assertEqual(spec_content_digest(rebased), spec_content_digest(self.h.spec))

    def test_content_changes_and_unlisted_specs_are_refused(self):
        edited = copy.deepcopy(self.h.spec)
        edited["title"] = edited["title"] + " (edited)"
        with self.assertRaisesRegex(GovernanceError, "outside the authorized batch"):
            self.check(spec=edited)
        other = {**self.grant, "specs": [{"spec_id": "SBX-0099", "content_digest": "sha256:" + "0" * 64}]}
        with self.assertRaisesRegex(GovernanceError, "outside the authorized batch"):
            self.check(grant=other)

    def test_batch_shape_is_bounded(self):
        for change in ({"specs": self.grant["specs"] * 2},
                       {"specs": self.grant["specs"] + [{"spec_id": "SBX-0002", "content_digest": "sha256:" + "1" * 64},
                                                         {"spec_id": "SBX-0003", "content_digest": "sha256:" + "2" * 64}]},
                       {"issue": 0}, {"specs": []}, {"expires_at": "2027-01-27T11:00:00Z"}):
            with self.subTest(change=list(change)), self.assertRaises(GovernanceError):
                validate_delegation({**self.grant, **change}, self.h.project, now=self.now)


if __name__ == "__main__":
    unittest.main()


class LiveBaseAndResumeTests(unittest.TestCase):
    def registered(self, profile="standard"):
        from types import SimpleNamespace
        spec = {"spec_id": "SBX-0003", "base_sha": "a" * 40, "title": "t"}
        return SimpleNamespace(execution_profile=profile, spec=spec, controller_refs=("refs/heads/factory-control",),
                               project={"repository": "o/p"})

    def test_live_spec_may_only_change_the_base(self):
        from factory_pipeline.cloud import _live_spec
        reg = self.registered()
        self.assertEqual(_live_spec(reg, {**reg.spec, "base_sha": "b" * 40})["base_sha"], "b" * 40)
        for bad in ({**reg.spec, "title": "x"}, {**reg.spec, "base_sha": "nope"}, None):
            with self.subTest(bad=bad), self.assertRaises(PipelineError):
                _live_spec(reg, bad)
        with self.assertRaises(PipelineError):
            _live_spec(self.registered("strict"), {**reg.spec, "base_sha": "b" * 40})

    def resume(self, verdict="CLEAN", state="SECURITY_VERIFIED", head="c" * 40, admitted=False):
        from unittest import mock
        from types import SimpleNamespace
        from factory_pipeline import cloud
        reg = self.registered()
        files = {}
        if admitted:
            files["tasks/SBX-0003-900/continuations/2.json"] = b'{"wave":2}'
        book = SimpleNamespace(
            resume_record=lambda t: {"spec_key": "a", "comment_id": "900", "next_wave": "attempt-2", "parent_run": "50"},
            load_task=lambda t: {"state": state, "candidate_sha": "c" * 40},
            store=SimpleNamespace(snapshot=lambda: SimpleNamespace(files=files)))
        sent = []
        core = SimpleNamespace(request=lambda m, p, b=None: sent.append(b) or (204, None))
        with mock.patch.object(cloud, "_pull_requests", return_value=[{"number": 7, "head": {"sha": head}}]), \
                mock.patch("factory_pipeline.providers.codex_review_state", return_value={"status": verdict}), \
                mock.patch.dict("os.environ", {"FACTORY_PROJECT_ID": "sandbox"}):
            result = cloud._resume_reviewed(core, None, reg, book, {"task_id": "SBX-0003-900"},
                                            {"a": (reg, "SBX-0003-900")}, "60")
        return result, sent

    def test_a_finished_review_resumes_the_recorded_wave_once(self):
        result, sent = self.resume()
        self.assertEqual(result, "resumed")
        self.assertEqual(sent[0]["inputs"]["wave"], "attempt-2")
        self.assertEqual(sent[0]["inputs"]["parent_run"], "50")
        for change in ({"verdict": "PENDING"}, {"verdict": "STALE"}, {"state": "REWORK_REQUIRED"},
                       {"state": "AUTHORIZED"}, {"head": "d" * 40}, {"admitted": True}):
            with self.subTest(change=change):
                self.assertEqual(self.resume(**change), ("busy", []))
