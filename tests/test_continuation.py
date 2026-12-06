"""v1.1.0 automatic wave continuation: trust chain for github-actions[bot] runs.

The owner's durable task authorization is the trust root. A bot-dispatched run
may only advance the next permitted wave of the same task, once, while the
lock, authorization and follow-up state hold, and only after a parent run of
that task. Its evidence is trusted only when the ledger admitted it.
"""
import os
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent))

from factory_pipeline import PipelineError, cloud, intake, orchestration  # noqa: E402
from factory_pipeline import pipeline as pl  # noqa: E402
from factory_state import StateError  # noqa: E402
from factory_state.ledger import StateBook  # noqa: E402
from test_pipeline import NOW, Harness, OfflineExecutor  # noqa: E402

FOLLOW = frozenset(orchestration.FOLLOW_UP_STATES)


class LedgerContinuationTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        self.ctx, self.book = self.h.ctx, self.h.book
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        ex = OfflineExecutor()
        pl.red(self.ctx, ex)
        pl.implement(self.ctx, self.h.dev(impl="def normalize_email(v):\n    return v\n"))
        pl.green(self.ctx, ex)                         # wrong implementation: REWORK_REQUIRED
        self.assertEqual(pl._load(self.ctx).state, "REWORK_REQUIRED")
        self.book.admit_run(self.ctx.task_id, "100", 1, "2026-11-27", 20)   # wave 1 (owner run)

    def admit(self, wave=2, run="200", parent="100", book=None, follow=FOLLOW, max_waves=3):
        (book or self.book).admit_continuation(self.ctx.task_id, wave, run, parent, self.h.auth, max_waves, follow)

    def test_next_wave_is_admitted_once_and_idempotent_for_its_own_jobs(self):
        self.admit()
        self.admit()                                      # a later stage job of the same run
        self.assertEqual(self.book.continuation_runs(self.ctx.task_id), frozenset({"200"}))
        events = [row["event"] for row in self.book.audit(self.ctx.task_id)]
        self.assertEqual(events.count("continuation_admitted"), 1)

    def test_replay_and_duplicate_dispatch_are_refused(self):
        self.admit()
        with self.assertRaisesRegex(StateError, "continuation replay"):
            self.admit(run="201")
        with self.assertRaisesRegex(StateError, "continuation replay"):
            self.admit(parent="999")

    def test_waves_must_follow_in_order_within_the_profile_budget(self):
        with self.assertRaisesRegex(StateError, "chain is broken"):
            self.admit(wave=3, run="300")
        self.admit()
        self.book.admit_run(self.ctx.task_id, "200", 1, "2026-11-27", 20)
        with self.assertRaisesRegex(StateError, "invalid continuation"):
            self.admit(wave=3, run="300", parent="200", max_waves=2)
        with self.assertRaisesRegex(StateError, "invalid continuation"):
            self.admit(wave=4, run="400", parent="200")
        with self.assertRaisesRegex(StateError, "invalid continuation"):
            self.admit(wave=1, run="150")
        self.admit(wave=3, run="300", parent="200")
        with self.assertRaisesRegex(StateError, "replay|out of order"):
            self.admit(wave=2, run="250")

    def test_parent_must_be_a_run_of_this_task(self):
        with self.assertRaisesRegex(StateError, "parent is not a run of this task"):
            self.admit(parent="555")
        self.book.admit_run("SBX-0001-999", "556", 1, "2026-11-27", 20)
        with self.assertRaisesRegex(StateError, "parent is not a run of this task"):
            self.admit(parent="556")
        with self.assertRaisesRegex(StateError, "invalid continuation"):
            self.admit(run="100")                          # a run cannot continue itself

    def test_revoked_expired_or_resolved_tasks_admit_nothing(self):
        late = StateBook(self.book.store, self.book.repository, lambda: "2026-11-28T10:00:00Z")
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.admit(book=late)
        with self.assertRaisesRegex(StateError, "does not need a continuation"):
            self.admit(follow=frozenset({"SECURITY_VERIFIED"}))
        self.book.revoke(self.h.auth["nonce"], "owner", "cancel")
        with self.assertRaisesRegex(StateError, "durable task authority"):
            self.admit()
        self.assertEqual(self.book.continuation_runs(self.ctx.task_id), frozenset())


class ProvenanceTests(unittest.TestCase):
    def source(self, actor="github-actions[bot]", kind="Bot", run_id=200, event="workflow_dispatch"):
        context = mock.Mock(repository="o/p", engine_repository="o/engine", engine_sha="e" * 40)
        registered = mock.Mock(owner="o", controller_refs=("refs/heads/factory-control",),
                               project={"repository": "o/p"})
        source = {"id": run_id, "path": cloud.PROJECT_CALLER_WORKFLOW, "repository": {"full_name": "o/p"},
                  "head_branch": "factory-control", "event": event,
                  "actor": {"login": actor, "type": kind}, "triggering_actor": {"login": actor, "type": kind},
                  "referenced_workflows": [{"path": "o/engine/" + cloud.ENGINE_STAGE_WORKFLOW + "@x",
                                            "sha": "e" * 40}]}
        return source, registered, context

    def test_bot_runs_are_trusted_only_when_the_ledger_admitted_them(self):
        source, registered, context = self.source()
        self.assertFalse(cloud._trusted_project_run(source, registered, context))
        self.assertFalse(cloud._trusted_project_run(source, registered, context, frozenset({"201"})))
        self.assertTrue(cloud._trusted_project_run(source, registered, context, frozenset({"200"})))
        for change in ({"kind": "User"}, {"actor": "mallory[bot]"}, {"event": "issues"}):
            with self.subTest(change=change):
                bad, registered, context = self.source(**change)
                self.assertFalse(cloud._trusted_project_run(bad, registered, context, frozenset({"200"})))

    def test_owner_runs_are_unchanged(self):
        source, registered, context = self.source(actor="o", kind="User")
        self.assertTrue(cloud._trusted_project_run(source, registered, context))


class InvocationTests(unittest.TestCase):
    ENV = {"GITHUB_ACTOR": "github-actions[bot]", "GITHUB_TRIGGERING_ACTOR": "github-actions[bot]",
           "GITHUB_EVENT_NAME": "workflow_dispatch", "FACTORY_RUNNER": "attempt-2-developer",
           "FACTORY_PARENT_RUN": "100", "GITHUB_REF": "refs/heads/main", "FACTORY_STAGE": "developer",
           "FACTORY_PILOT_COMMENT_ID": "501", "GITHUB_REPOSITORY": "example-owner/software-factory",
           "GITHUB_ACTIONS": "true", "GITHUB_SHA": "a" * 40}

    def main(self, **change):
        import shutil, tempfile
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        registry = Path(tmp.name) / ".factory"
        shutil.copytree(Path(cloud.__file__).parent / "projects", registry)
        env = {**self.ENV,
               "FACTORY_REGISTRY_DIR": str(registry),
               "FACTORY_PROJECT_ID": "sandbox",
               "FACTORY_SPEC_KEY": "email-normalization",
               **change}
        with mock.patch.dict(os.environ, env, clear=False), \
                mock.patch.object(cloud, "installation_api", side_effect=RuntimeError("reached credentials")):
            return cloud.main()

    def test_bot_invocations_need_a_continuation_wave_and_parent(self):
        for change in ({"GITHUB_TRIGGERING_ACTOR": "o"}, {"FACTORY_PARENT_RUN": ""},
                       {"FACTORY_RUNNER": "attempt-4-developer"}, {"FACTORY_RUNNER": "x;rm"},
                       {"GITHUB_EVENT_NAME": "issues"}, {"GITHUB_ACTOR": "mallory[bot]"}):
            with self.subTest(change=change), self.assertRaisesRegex(PipelineError, "untrusted controller"):
                self.main(**change)
        # Shapes accepted here; the durable ledger decides (continuation or scheduler claim).
        for runner in ("attempt-2-developer", "attempt-1-developer", "tester"):
            with self.subTest(runner=runner), self.assertRaisesRegex(RuntimeError, "reached credentials"):
                self.main(FACTORY_RUNNER=runner)

    def test_route_admits_only_continuation_shaped_bot_dispatches(self):
        base = {"GITHUB_ACTOR": "github-actions[bot]", "GITHUB_TRIGGERING_ACTOR": "github-actions[bot]",
                "GITHUB_EVENT_NAME": "workflow_dispatch", "GITHUB_REF": "refs/heads/main",
                "FACTORY_OPERATION": "run", "FACTORY_PROJECT_ID": "sandbox", "FACTORY_SPEC_KEY": "email-normalization",
                "FACTORY_COMMENT_ID": "501", "FACTORY_WAVE": "attempt-2", "FACTORY_PARENT_RUN": "100",
                "GITHUB_REPOSITORY": "example-owner/software-factory", "GITHUB_ACTIONS": "true",
                "GITHUB_SHA": "a" * 40}
        with tempfile_output() as output:
            with mock.patch.dict(os.environ, {**base, "GITHUB_OUTPUT": output}):
                intake.main()
            self.assertIn("operation=run", Path(output).read_text())
        with tempfile_output() as output,                 mock.patch.dict(os.environ, {**base, "FACTORY_OPERATION": "schedule", "FACTORY_WAVE": "",
                                             "GITHUB_OUTPUT": output}):
            intake.main()                                 # a scheduler pass adds no authority
        for change in ({"FACTORY_OPERATION": "cancel"}, {"FACTORY_WAVE": "attempt-4"}, {"FACTORY_WAVE": ""},
                       {"FACTORY_PARENT_RUN": "x"}, {"GITHUB_TRIGGERING_ACTOR": "o"},
                       {"GITHUB_REF": "refs/heads/other"}):
            with self.subTest(change=change), tempfile_output() as output, \
                    mock.patch.dict(os.environ, {**base, **change, "GITHUB_OUTPUT": output}), \
                    self.assertRaises(PipelineError):
                intake.main()


class tempfile_output:
    def __enter__(self):
        import tempfile
        handle, self.path = tempfile.mkstemp()
        os.close(handle)
        return self.path

    def __exit__(self, *exc):
        os.unlink(self.path)


if __name__ == "__main__":
    unittest.main()
