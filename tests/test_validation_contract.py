"""FIX-17 regression tests using the real offline pipeline and oracle."""
import copy
import unittest

from test_pipeline import Harness, OfflineExecutor, NOW, ORACLE, GOOD, pl, PipelineError, advance
from factory_governance.policy import CORE_POLICY, policy_digest
from factory_governance.canonical import digest
from factory_governance.project import validate_project
from factory_governance.spec import validate_spec
from factory_pipeline.registry import validate_binding
from factory_exec.oracle import CaseResult


class ValidationContractTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        self.ctx = self.h.ctx
        self.ex = OfflineExecutor()

    def target(self, mode, source=None):
        self.h.spec["oracle_target"] = {"module": "factory_pilot.email", "function": "normalize_email",
                                        "mode": mode}
        if source is not None:
            self.ctx.base_tree["factory_pilot/__init__.py"] = b""
            self.ctx.base_tree["factory_pilot/email.py"] = source.encode()
        self.h.auth = self.h.authorization("Z" * 32)

    def start(self):
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())

    def test_explicit_new_function_can_reach_green(self):
        self.target("new_function", "def existing(value):\n    return value\n")
        self.start()
        self.assertEqual(pl.red(self.ctx, self.ex).state, "RED_VERIFIED")
        pl.implement(self.ctx, self.h.dev(GOOD + "\ndef existing(value):\n    return value\n"))
        self.assertEqual(pl.green(self.ctx, self.ex).state, "GREEN_VERIFIED")

    def test_explicit_new_module(self):
        self.target("new_module")
        self.start()
        self.assertEqual(pl.red(self.ctx, self.ex).state, "RED_VERIFIED")

    def test_existing_missing_function_is_not_red(self):
        self.target("existing_function", "def other():\n    pass\n")
        self.start()
        with self.assertRaisesRegex(PipelineError, "red verification inconclusive"):
            pl.red(self.ctx, self.ex)
        self.assertEqual(pl._load(self.ctx).state, "TESTS_GENERATED")

    def test_legacy_missing_function_is_not_red(self):
        self.ctx.base_tree["factory_pilot/email.py"] = b"def other(): pass\n"
        self.start()
        with self.assertRaisesRegex(PipelineError, "red verification inconclusive"):
            pl.red(self.ctx, self.ex)

    def test_import_error_not_red(self):
        self.target("new_function", "raise ModuleNotFoundError(name='factory_pilot.email')\n")
        self.start()
        with self.assertRaisesRegex(PipelineError, "red verification inconclusive"):
            pl.red(self.ctx, self.ex)

    def test_noncallable_is_not_missing(self):
        self.target("new_function", "normalize_email = None\n")
        self.start()
        with self.assertRaisesRegex(PipelineError, "red verification inconclusive"):
            pl.red(self.ctx, self.ex)

    def test_missing_module_not_new_function(self):
        self.target("new_function", "def other(): pass\n")
        self.start()
        class MissingModule(OfflineExecutor):
            def acceptance(self, tree, tests, phase):
                return [CaseResult(c["id"], c["criterion"], "missing", "module not found") for c in tests["cases"]]
        with self.assertRaisesRegex(PipelineError, "red verification inconclusive"):
            pl.red(self.ctx, MissingModule())

    def test_mode_conflict_rejected_before_reservation(self):
        self.target("new_function")
        with self.assertRaisesRegex(PipelineError, "contradicts base module presence"):
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertIsNone(self.h.book.active_task())
        self.assertIsNone(self.h.book.load_task(self.ctx.task_id))

    def test_target_tampering_invalidates_authorization(self):
        self.target("new_function", "def other(): pass\n")
        self.h.spec["oracle_target"]["function"] = "other"
        with self.assertRaises(Exception) as caught:
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertIn("spec_digest", str(caught.exception))
        self.assertIsNone(self.h.book.active_task())

    def test_registry_and_tester_cannot_switch_target(self):
        self.target("new_function", "def other(): pass\n")
        with self.assertRaisesRegex(PipelineError, "registered binding differs"):
            validate_binding(self.h.spec, {"path":"spec.json","test_module":"factory_pilot.email",
                                           "test_function":"other"})
        pl.authorize(self.ctx, self.h.auth, NOW)
        wrong = copy.deepcopy(ORACLE)
        for case in wrong["cases"]:
            case["function"] = "other"
        with self.assertRaisesRegex(PipelineError, "human-authorized target"):
            pl.tests(self.ctx, self.h.tester_output(oracle=wrong))
        self.assertEqual(pl._load(self.ctx).state, "AUTHORIZED")

    def test_unsupported_coverage_rejected_before_nonce_and_lock(self):
        for profile in ("business", "critical"):
            with self.subTest(profile=profile):
                h = Harness()
                try:
                    h.project["profile"] = profile
                    h.project["required_validations"] = list(CORE_POLICY["required_validations"][profile])
                    h.project["human_approval"]["require_codeowner"] = profile == "critical"
                    h.spec["profile"] = profile
                    if profile == "critical":
                        h.spec["rollback"] = {"required": True, "plan": "Revert the candidate commit."}
                    validate_project(h.project)
                    validate_spec(h.spec, h.project)
                    h.auth = h.authorization("Z" * 32)
                    self.assertEqual(h.auth["policy_digest"], policy_digest())
                    before = h.book.store.snapshot().files.copy()
                    with self.assertRaisesRegex(PipelineError, "no accredited evidence producer.*coverage"):
                        pl.authorize(h.ctx, h.auth, NOW)
                    self.assertEqual(h.book.store.snapshot().files, before)
                    self.assertIsNone(h.book.active_task())
                    self.assertIsNone(h.book.load_task(h.ctx.task_id))
                finally:
                    h.close()

    def test_standard_with_explicit_coverage_requirement_rejected(self):
        self.h.project["required_validations"].append("coverage")
        self.h.auth = self.h.authorization("Z" * 32)
        with self.assertRaisesRegex(PipelineError, "no accredited evidence producer.*coverage"):
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertIsNone(self.h.book.active_task())

    def test_escalated_spec_profile_rejected_even_on_standard_project(self):
        self.h.spec["profile"] = "business"
        self.h.auth = self.h.authorization("Z" * 32)
        with self.assertRaisesRegex(PipelineError, "no accredited evidence producer.*coverage"):
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertIsNone(self.h.book.active_task())

    def test_standard_legacy_pipeline_still_green(self):
        self.start()
        self.assertEqual(pl.red(self.ctx, self.ex).state, "RED_VERIFIED")
        pl.implement(self.ctx, self.h.dev())
        self.assertEqual(pl.green(self.ctx, self.ex).state, "GREEN_VERIFIED")
