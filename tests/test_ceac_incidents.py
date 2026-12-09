"""Regression tests for the two CEAC Virtual batch incidents (engine c20e3bb).

CEAC-0105 (run 47936829388) and CEAC-0107 attempt 3 (run 48278611319): a stage whose
provider output was already received failed with *_stage_persistence because the single
compare-and-swap of StateBook.transaction lost against a moved (or stale) ledger ref.
The cause was not visible in the diagnostic.

CEAC-0107: the Tester's oracle omitted "args" in all 11 cases. The executor called the
target without arguments, so cases expecting TypeError passed vacuously, the others could
never pass, RED was a false positive and three Developer inferences were spent on rework.

Offline: real governance, GitHubRefStore over a simulated GitHub API, the real oracle worker.
No provider is called; every provider stub fails the test if invoked more than expected.
"""

import copy
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

REPO_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(REPO_ROOT))
sys.path.insert(0, str(REPO_ROOT / "tests"))

import test_pipeline as tp  # noqa: E402
from factory_governance import GovernanceError  # noqa: E402
from factory_governance.spec import validate_spec  # noqa: E402
from factory_pipeline import PipelineError, StageFailure  # noqa: E402
from factory_pipeline import pipeline as pl  # noqa: E402
from factory_pipeline.controller import advance, persistence_failure  # noqa: E402
from factory_pipeline.validation_contract import oracle_input_errors  # noqa: E402
from factory_state import ConflictError, StateError  # noqa: E402
from factory_state import ledger  # noqa: E402

DECLARED = [["  Alice@Example.COM "], ["alice.example.com"],
            [tp.ORACLE["cases"][2]["args"][0]], [5]]


def without_args(oracle):
    """The shape of the CEAC-0107 oracle: every case lacks args."""
    oracle = copy.deepcopy(oracle)
    for case in oracle["cases"]:
        case.pop("args")
    return oracle


def spec_with_args(args=DECLARED):
    spec = tp.load("spec")
    for ac, value in zip(spec["acceptance_criteria"], args):
        ac["args"] = copy.deepcopy(value)
    return spec


class NoInference:
    """Provider stub that allows a fixed number of calls and then fails the test."""

    def __init__(self, test, output, allowed=1):
        self.test, self.output, self.allowed, self.calls = test, output, allowed, 0

    def __call__(self, task):
        self.calls += 1
        if self.calls > self.allowed:
            self.test.fail("a provider was called again: duplicate inference")
        return self.output() if callable(self.output) else self.output


def forbidden_executor(test):
    class Executor:
        def acceptance(self, tree, tests, phase):
            test.fail(f"{phase} executed an oracle with unbound inputs")

        def regression(self, tree):
            test.fail("regression executed an oracle with unbound inputs")
    return Executor()


class OracleInputBindingTests(unittest.TestCase):
    """CEAC-0107: oracle inputs are bound to the acceptance criteria before any execution."""

    def setUp(self):
        self.h = tp.Harness()
        self.ctx = self.h.ctx
        self.addCleanup(self.h.close)

    def state(self):
        return pl._load(self.ctx).state

    def legacy_tests(self):
        """Record the CEAC-0107 oracle as the c20e3bb engine accepted it (no input binding)."""
        with patch.object(pl, "oracle_input_errors", return_value=[]):
            pl.tests(self.ctx, self.h.tester_output(without_args(tp.ORACLE)))

    def test_incident_shape_passes_vacuously_without_the_guard(self):
        """Documents the defect: without args the executor calls normalize_email()."""
        results = tp.OfflineExecutor().acceptance(
            {"factory_pilot/__init__.py": b"", "factory_pilot/email.py": tp.GOOD.encode()},
            without_args(tp.ORACLE), "green")
        statuses = {r.id: r.status for r in results}
        self.assertEqual(statuses["T-4"], "pass")          # raises TypeError: vacuous
        self.assertNotEqual(statuses["T-1"], "pass")       # can never return the expected value

    def test_tester_oracle_without_args_is_refused(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        with self.assertRaises(StageFailure) as error:
            pl.validate_tester(self.ctx, self.h.tester_output(without_args(tp.ORACLE)))
        self.assertEqual(error.exception.diagnostic, {"code": "tester_oracle_inputs", "outcome": "invalid"})
        with self.assertRaises(StageFailure):
            pl.tests(self.ctx, self.h.tester_output(without_args(tp.ORACLE)))
        self.assertEqual(self.state(), "AUTHORIZED")
        self.assertEqual(self.h.book.evidence(self.ctx.task_id), {})

    def test_errors_name_every_case_without_args(self):
        errors = oracle_input_errors(self.ctx.spec, without_args(tp.ORACLE))
        self.assertEqual(len(errors), 4)
        self.assertTrue(all("args missing" in e for e in errors))
        self.assertEqual(oracle_input_errors(self.ctx.spec, tp.ORACLE), [])

    def test_declared_criterion_args_bind_every_case_exactly(self):
        spec = spec_with_args()
        self.assertEqual(oracle_input_errors(spec, tp.ORACLE), [])
        wrong = copy.deepcopy(tp.ORACLE)
        wrong["cases"][0]["args"] = ["alice@example.com"]
        self.assertEqual(oracle_input_errors(spec, wrong), ["T-1: args differ from AC-1"])
        typed = copy.deepcopy(tp.ORACLE)
        typed["cases"][3]["args"] = [5.0]
        self.assertEqual(oracle_input_errors(spec, typed), ["T-4: args differ from AC-4"])
        boolean = spec_with_args(DECLARED[:3] + [[True]])
        one = copy.deepcopy(tp.ORACLE)
        one["cases"][3]["args"] = [1]
        self.assertEqual(oracle_input_errors(boolean, one), ["T-4: args differ from AC-4"])
        keyword = copy.deepcopy(tp.ORACLE)
        keyword["cases"][1]["kwargs"] = {"strict": True}
        self.assertEqual(oracle_input_errors(spec, keyword), ["T-2: args differ from AC-2"])

    def test_zero_argument_call_is_legitimate_but_explicit(self):
        spec = spec_with_args([[], [], [], []])
        zero = copy.deepcopy(tp.ORACLE)
        for case in zero["cases"]:
            case["args"] = []
        self.assertEqual(oracle_input_errors(spec, zero), [])
        self.assertEqual(len(oracle_input_errors(spec, without_args(tp.ORACLE))), 4)
        self.assertEqual(len(oracle_input_errors(spec, tp.ORACLE)), 4)

    def test_red_refuses_a_stored_unbound_oracle_without_executing(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        self.legacy_tests()
        with self.assertRaisesRegex(PipelineError, "oracle inputs are not bound"):
            pl.red(self.ctx, forbidden_executor(self))
        self.assertEqual(self.state(), "TESTS_GENERATED")
        kinds = [e["record"]["kind"] for e in self.h.book.evidence(self.ctx.task_id).values()]
        self.assertNotIn("red_tests", kinds)

    def test_green_refuses_an_unbound_oracle_without_spending_rework(self):
        ex = tp.OfflineExecutor()
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        self.legacy_tests()
        with patch.object(pl, "oracle_input_errors", return_value=[]):
            pl.red(self.ctx, ex)                            # the false-positive RED of CEAC-0107
        pl.implement(self.ctx, self.h.dev(tp.GOOD))
        with self.assertRaisesRegex(PipelineError, "oracle inputs are not bound"):
            pl.green(self.ctx, forbidden_executor(self))
        task = pl._load(self.ctx)
        self.assertEqual((task.state, task.rework_count), ("IMPLEMENTED", 0))


class SpecArgumentSchemaTests(unittest.TestCase):
    def setUp(self):
        self.project = tp.load("project")

    def test_declared_args_validate_including_zero_arguments(self):
        validate_spec(spec_with_args(), self.project)
        validate_spec(spec_with_args([[], [], [], []]), self.project)
        validate_spec(tp.load("spec"), self.project)       # legacy specifications stay valid

    def test_partial_or_non_portable_args_are_refused(self):
        partial = spec_with_args()
        del partial["acceptance_criteria"][1]["args"]
        with self.assertRaisesRegex(GovernanceError, "every criterion or for none"):
            validate_spec(partial, self.project)
        for bad in ([1.5], "x", [{"k": 0.5}], None):
            spec = spec_with_args()
            spec["acceptance_criteria"][0]["args"] = bad
            with self.assertRaises(GovernanceError, msg=repr(bad)):
                validate_spec(spec, self.project)


class TransientPersistenceTests(unittest.TestCase):
    """CEAC-0105 / CEAC-0107 attempt 3: a lost CAS after the receipt is recovered safely."""

    def setUp(self):
        self.h = tp.Harness()
        self.ctx = self.h.ctx
        self.addCleanup(self.h.close)
        backoff = patch.object(ledger, "TRANSACTION_BACKOFF", 0)
        backoff.start()
        self.addCleanup(backoff.stop)
        self.store = self.h.book.store
        self.commit = self.store.commit

    def state(self):
        return pl._load(self.ctx).state

    def conflicting(self, prefix, times, before=None):
        """Lose the stage CAS `times` times, optionally after a concurrent write."""
        lost = []

        def commit(expected, changes, message):
            if message.startswith(prefix) and len(lost) < times:
                lost.append(message)
                if before is not None:
                    before()
                raise ConflictError("state ref moved")
            return self.commit(expected, changes, message)
        return patch.object(self.store, "commit", side_effect=commit), lost

    def stages(self, **overrides):
        return {**dict(tester=None, developer=None, executor=None, scanner=None, reviewer=None, auditor=None),
                **overrides}

    def test_tester_stage_recovers_from_a_lost_cas_without_new_inference(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        tester = NoInference(self, self.h.tester_output)
        conflict, lost = self.conflicting("factory: finish AUTHORIZED", 1)
        with conflict:
            task = advance(self.ctx, **self.stages(tester=tester))
        self.assertEqual((task.state, tester.calls, len(lost)), ("TESTS_GENERATED", 1, 1))
        kinds = [e["record"]["kind"] for e in self.h.book.evidence(self.ctx.task_id).values()]
        self.assertEqual(kinds, ["tests_generated"])
        self.assertEqual(self.h.book.verify_audit(self.ctx.task_id), [])

    def test_developer_stage_recovers_from_a_lost_cas_without_new_inference(self):
        ex = tp.OfflineExecutor()
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        pl.tests(self.ctx, self.h.tester_output())
        pl.red(self.ctx, ex)
        developer = NoInference(self, lambda: self.h.dev(tp.GOOD))
        conflict, lost = self.conflicting("factory: finish RED_VERIFIED", 2)
        with conflict:
            task = advance(self.ctx, **self.stages(developer=developer))
        self.assertEqual((task.state, developer.calls, len(lost)), ("IMPLEMENTED", 1, 2))
        kinds = sorted(e["record"]["kind"] for e in self.h.book.evidence(self.ctx.task_id).values())
        self.assertEqual(kinds.count("implementation"), 1)

    def test_persistent_conflict_reports_its_cause_and_replays_later(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        tester = NoInference(self, self.h.tester_output)
        conflict, lost = self.conflicting("factory: finish AUTHORIZED", ledger.RETRIES)
        with conflict, self.assertRaises(StageFailure) as error:
            advance(self.ctx, **self.stages(tester=tester))
        self.assertEqual(error.exception.diagnostic, {"code": "tester_stage_persistence", "outcome": "received",
                                                      "cause": "ConflictError"})
        self.assertEqual((self.state(), len(lost)), ("AUTHORIZED", ledger.RETRIES))
        self.assertEqual(advance(self.ctx, **self.stages(tester=tester)).state, "TESTS_GENERATED")
        self.assertEqual(tester.calls, 1)

    def test_revocation_between_attempts_is_honoured(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        tester = NoInference(self, self.h.tester_output)

        def revoke():
            self.commit_unpatched(lambda: self.h.book.revoke(self.h.auth["nonce"], tp.OWNER, "owner revoked"))

        conflict, lost = self.conflicting("factory: finish AUTHORIZED", 1, before=revoke)
        with conflict, self.assertRaisesRegex(PipelineError, "authority changed before commit"):
            advance(self.ctx, **self.stages(tester=tester))
        self.assertEqual((self.state(), tester.calls), ("AUTHORIZED", 1))
        self.assertEqual(self.h.book.evidence(self.ctx.task_id), {})

    def test_stage_persisted_concurrently_is_not_applied_twice(self):
        pl.authorize(self.ctx, self.h.auth, tp.NOW)
        tester = NoInference(self, self.h.tester_output)

        def concurrent_persist():
            self.commit_unpatched(lambda: pl.tests(self.ctx, self.h.tester_output()))

        conflict, _ = self.conflicting("factory: finish AUTHORIZED", 1, before=concurrent_persist)
        with conflict, self.assertRaisesRegex(PipelineError, "state or authority changed before commit"):
            advance(self.ctx, **self.stages(tester=tester))
        kinds = [e["record"]["kind"] for e in self.h.book.evidence(self.ctx.task_id).values()]
        self.assertEqual((self.state(), kinds), ("TESTS_GENERATED", ["tests_generated"]))

    def commit_unpatched(self, write):
        with patch.object(self.store, "commit", side_effect=self.commit):
            write()


class StateBookTransactionTests(unittest.TestCase):
    def setUp(self):
        self.h = tp.Harness()
        self.addCleanup(self.h.close)
        self.book = self.h.book
        backoff = patch.object(ledger, "TRANSACTION_BACKOFF", 0)
        backoff.start()
        self.addCleanup(backoff.stop)

    def write(self, book):
        self.runs += 1
        book.store.commit(None, {"probe.json": b"{}"}, "probe")
        return self.runs

    def test_lost_cas_replays_the_action_on_a_fresh_snapshot(self):
        self.runs = 0
        commit, seen = self.book.store.commit, []

        def flaky(expected, changes, message):
            seen.append(expected)
            if len(seen) == 1:
                commit(expected, {"other.json": b"{}"}, "concurrent writer")
                raise ConflictError("state ref moved")
            return commit(expected, changes, message)

        with patch.object(self.book.store, "commit", side_effect=flaky):
            self.assertEqual(self.book.transaction(self.write, "probe"), 2)
        self.assertNotEqual(seen[0], seen[1])
        files = self.book.store.snapshot().files
        self.assertIn("probe.json", files)
        self.assertIn("other.json", files)

    def test_other_failures_are_not_retried(self):
        self.runs = 0
        with patch.object(self.book.store, "commit", side_effect=StateError("write outcome unknown")):
            with self.assertRaises(StateError):
                self.book.transaction(self.write, "probe")
        self.assertEqual(self.runs, 1)

    def test_retries_are_bounded(self):
        self.runs = 0
        with patch.object(self.book.store, "commit", side_effect=ConflictError("state ref moved")):
            with self.assertRaises(ConflictError):
                self.book.transaction(self.write, "probe")
        self.assertEqual(self.runs, ledger.RETRIES)


class PersistenceDiagnosticTests(unittest.TestCase):
    def test_cause_and_status_without_sensitive_detail(self):
        cause = StateError("GitHub API create blob failed token=ghs_secret", ["HTTP 502", "tasks/X/calls/abc"])
        failure = persistence_failure("developer_stage_persistence", "Developer stage persistence failed", cause)
        self.assertEqual(failure.diagnostic, {"code": "developer_stage_persistence", "outcome": "received",
                                              "cause": "StateError", "http_status": 502})
        self.assertNotIn("ghs_secret", repr(failure.diagnostic))

    def test_unusual_cause_names_are_dropped(self):
        weird = type("leak_token_value", (Exception,), {})()
        failure = persistence_failure("receipt_persistence", "x", weird, "unknown")
        self.assertEqual(failure.diagnostic, {"code": "receipt_persistence", "outcome": "unknown"})


if __name__ == "__main__":
    unittest.main()
