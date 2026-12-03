"""Isolated operational accreditation using the real durable ledger.

No GitHub API, provider credentials, inference or production refs are used.
"""
import json
import subprocess
import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace

from factory_governance.canonical import digest
from factory_governance.policy import policy_digest
from factory_pipeline import PipelineError, cloud
from factory_state import StateError
from factory_state.delegation import DelegationQuota
from factory_state.ledger import StateBook, nonce_key
from factory_state.store import GitRefStore

ROOT = Path(__file__).resolve().parents[1]


class OperationalBudgetTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        subprocess.run(["git", "init", "-q", "--bare", str(self.root)], check=True)
        self.now = "2026-11-30T12:00:00Z"
        self.project = json.loads((ROOT / "factory_pipeline/projects/sandbox.json").read_text())
        self.grant = {
            "schema_version": "factory.delegation/v1", "owner": "example-owner",
            "repository": self.project["repository"], "branch": "main",
            "project_digest": digest(self.project), "policy_digest": policy_digest(),
            "nonce": "g" * 32, "issued_at": self.now,
            "expires_at": "2026-11-30T13:00:00Z",
            "operations": ["generate_tests", "implement", "verify"],
            "write_scope": ["factory_demo/reading.py", "tests/test_reading.py"],
            "budget": {"max_tasks": 1, "max_agent_invocations_per_task": 1,
                       "max_minutes_per_run": 15, "max_runs_per_day": 1},
        }
        self.auth = {"nonce": "c" * 32, "expires_at": self.grant["expires_at"]}
        self.task = {"state": "AUTHORIZED"}
        self.book = self.fresh()
        self.book.transaction(self.admit, "isolated accreditation admission")

    def fresh(self):
        return StateBook(GitRefStore(self.root), self.project["repository"], lambda: self.now)

    def admit(self, book):
        DelegationQuota(book).reserve(self.grant, self.project, task_id="test-task",
                                      child_nonce=self.auth["nonce"],
                                      authorization_digest=digest(self.auth))
        book.save_task("test-task", self.task, None)
        self.run_admission(book, "100")

    def run_admission(self, book, run_id, attempt=1):
        book.admit_run("test-task", run_id, attempt, "2026-11-30", 20,
                       grant_key=nonce_key(self.grant["nonce"]), grant_limit=1)

    def call(self, book, key, response=None):
        book.record_call("test-task", key, self.task, self.auth, response,
                         limit=self.grant["budget"]["max_agent_invocations_per_task"])

    def test_run_idempotence_and_daily_exhaustion_after_restart(self):
        book = self.fresh()
        before = book.store.snapshot()
        self.run_admission(book, "100")
        self.assertEqual(book.store.snapshot(), before)
        for run, attempt in (("101", 1), ("100", 2)):
            with self.subTest(run=run, attempt=attempt):
                with self.assertRaisesRegex(StateError, "delegation daily run budget exhausted"):
                    self.run_admission(book, run, attempt)
                self.assertEqual(book.store.snapshot(), before)

    def test_unknown_call_cannot_be_replayed_or_replaced(self):
        self.call(self.book, "a" * 64)
        book = self.fresh()
        before = book.store.snapshot()
        self.assertEqual(book.call_receipt("test-task", "a" * 64), {"status": "reserved"})
        with self.assertRaisesRegex(StateError, "already reserved"):
            self.call(book, "a" * 64)
        with self.assertRaisesRegex(StateError, "inference budget exhausted"):
            self.call(book, "b" * 64)
        self.assertEqual(book.store.snapshot(), before)

    def test_received_call_preserved_and_budget_not_refunded(self):
        self.call(self.book, "a" * 64)
        self.call(self.book, "a" * 64, {"synthetic": True})
        book = self.fresh()
        before = book.store.snapshot()
        with self.assertRaisesRegex(StateError, "receipt already recorded"):
            self.call(book, "a" * 64, {"synthetic": False})
        with self.assertRaisesRegex(StateError, "inference budget exhausted"):
            self.call(book, "b" * 64)
        self.assertEqual(book.store.snapshot(), before)

    def test_grant_revocation_fences_active_call_and_receipt(self):
        self.call(self.book, "a" * 64)
        DelegationQuota(self.book).revoke(self.grant["nonce"], owner="example-owner", reason="fixture")
        book = self.fresh()
        self.assertTrue(book.is_revoked(self.auth["nonce"]))
        before = book.store.snapshot()
        with self.assertRaisesRegex(StateError, "lacks durable authority"):
            self.call(book, "a" * 64, {"synthetic": True})
        with self.assertRaisesRegex(StateError, "lacks durable authority"):
            self.call(book, "b" * 64)
        self.assertEqual(book.store.snapshot(), before)

    def test_expiry_fences_reservation_and_receipt(self):
        self.call(self.book, "a" * 64)
        self.now = self.auth["expires_at"]
        book = self.fresh()
        before = book.store.snapshot()
        with self.assertRaisesRegex(StateError, "lacks durable authority"):
            self.call(book, "a" * 64, {"synthetic": True})
        with self.assertRaisesRegex(StateError, "lacks durable authority"):
            self.call(book, "b" * 64)
        self.assertEqual(book.store.snapshot(), before)

    def test_release_does_not_refund_task_quota(self):
        self.call(self.book, "a" * 64)
        self.book.release("test-task", "CANCELLED")
        book = self.fresh()
        self.assertIsNone(book.active_task())
        before = book.store.snapshot()
        with self.assertRaisesRegex(StateError, "task quota exhausted"):
            DelegationQuota(book).reserve(self.grant, self.project, task_id="second-task",
                                          child_nonce="d" * 32,
                                          authorization_digest=digest({"fixture": 2}))
        self.assertEqual(book.store.snapshot(), before)
        self.assertEqual(book.verify_audit("test-task"), [])


class HostedRunDeadlineTests(unittest.TestCase):
    def test_120_minute_deadline_stops_work_and_refuses_late_admission(self):
        started = "2026-11-30T12:00:00Z"
        now = ["2026-11-30T13:59:00Z"]
        run_id, attempt, core_sha = "9001", 1, "a" * 40

        class Core:
            def request(self, method, path, body=None):
                assert method == "GET" and path == f"actions/runs/{run_id}/attempts/{attempt}"
                return 200, {"id": int(run_id), "run_attempt": attempt,
                             "head_sha": core_sha, "run_started_at": started}

        project = json.loads((ROOT / "factory_pipeline/projects/sandbox.json").read_text())
        ctx = SimpleNamespace(
            run={"id": run_id, "attempt": attempt}, core_sha=core_sha,
            project=project, task_id="deadline-task", clock=lambda: now[0],
        )
        admit = cloud._hosted_budget(Core(), ctx, None)
        self.assertEqual(ctx.inference_limit, 12)
        self.assertEqual(ctx.check_budget(), 60)

        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            subprocess.run(["git", "init", "-q", "--bare", str(root)], check=True)
            book = StateBook(GitRefStore(root), project["repository"], lambda: now[0])
            admit(book)
            before = book.store.snapshot()
            now[0] = "2026-11-30T14:00:00Z"
            with self.assertRaisesRegex(PipelineError, "hosted run time budget exhausted"):
                ctx.check_budget()
            with self.assertRaisesRegex(PipelineError, "hosted run time budget exhausted"):
                admit(book)
            self.assertEqual(book.store.snapshot(), before)

    def test_hosted_deadline_refuses_mismatched_run_provenance(self):
        project = json.loads((ROOT / "factory_pipeline/projects/sandbox.json").read_text())

        class Core:
            def request(self, method, path, body=None):
                return 200, {"id": 9002, "run_attempt": 1, "head_sha": "b" * 40,
                             "run_started_at": "2026-11-30T12:00:00Z"}

        ctx = SimpleNamespace(
            run={"id": "9002", "attempt": 1}, core_sha="c" * 40,
            project=project, task_id="wrong-head", clock=lambda: "2026-11-30T12:01:00Z",
        )
        with self.assertRaisesRegex(PipelineError, "hosted run budget provenance mismatch"):
            cloud._hosted_budget(Core(), ctx, None)
