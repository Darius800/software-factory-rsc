"""FIX-17 coverage: real line events, exact bytes and adversarial refusal."""
import copy
import os
import sys
import unittest
from unittest.mock import patch

from test_pipeline import Harness, OfflineExecutor, FakeSandbox, NOW, ORACLE, GOOD, pl, PipelineError
from factory_exec import ExecError
from factory_exec.coverage_worker import CoverageRefused, METRIC, MAX_LINES, prepare, measure
from factory_exec.line_coverage import measure_coverage, validate_report, encode_hits, decode_hits
from factory_exec import sandbox as sbx
from factory_governance.canonical import canonical_bytes, digest
from factory_exec.oracle import MAX_CASES
from factory_state.store import MAX_FILE
from factory_governance.policy import CORE_POLICY
from factory_governance.spec import scope_fingerprint
from factory_pipeline.cloud import PilotExecutor
from factory_pipeline.registry import registered_task, prepare_registration

PATH = "factory_pilot/email.py"
CONTRACT = {"metric": METRIC, "minimum_percent": 100}


class CoverageExecutor(OfflineExecutor):
    def coverage(self, source, oracle, contract, path):
        box = FakeSandbox({})
        try:
            return measure_coverage(box, source, oracle, contract, path, python=sys.executable)
        finally:
            box.dir.cleanup()


class CoverageTests(unittest.TestCase):
    def setUp(self):
        self.h = Harness()
        self.addCleanup(self.h.close)
        self.ctx = self.h.ctx
        self.ex = CoverageExecutor()

    def configure(self, profile="business", threshold=100):
        self.h.project["profile"] = profile
        self.h.project["required_validations"] = list(CORE_POLICY["required_validations"][profile])
        self.h.project["human_approval"]["require_codeowner"] = profile == "critical"
        self.h.spec["profile"] = profile
        if profile == "critical":
            self.h.spec["rollback"] = {"required": True, "plan": "Revert the candidate commit."}
        self.h.spec["oracle_target"] = {"module": ORACLE["module"], "function": "normalize_email", "mode": "new_module"}
        self.h.spec["coverage_contract"] = {"metric": METRIC, "minimum_percent": threshold}
        self.h.auth = self.h.authorization("C" * 32)

    def implemented(self, source=GOOD, extra=None):
        pl.authorize(self.ctx, self.h.auth, NOW)
        pl.tests(self.ctx, self.h.tester_output())
        pl.red(self.ctx, self.ex)
        return pl.implement(self.ctx, self.h.dev(source, extra=extra))

    def test_real_business_coverage_passes_and_persists_exact_receipt(self):
        self.configure()
        candidate = self.implemented()
        final = pl.green(self.ctx, self.ex)
        self.assertEqual(final.state, "GREEN_VERIFIED")
        receipt = pl._artifact(self.ctx, f"coverage_{candidate.candidate_sha}.json")
        self.assertEqual(receipt["candidate_sha"], candidate.candidate_sha)
        report = receipt["report"]
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["executable_lines"], report["covered_lines"])
        self.assertEqual(report["oracle_digest"], digest(ORACLE))
        self.assertEqual(report["schema_version"], "factory.coverage/v2")
        self.assertEqual(sorted({line for row in report["cases"]
                                 for line in decode_hits(report["executable_lines"], row["covered_bitmap"])}),
                         report["covered_lines"])
        records = [v["record"] for v in self.h.book.evidence(self.ctx.task_id).values()
                   if v["record"]["kind"] == "coverage"]
        self.assertEqual(len(records), 1)
        self.assertEqual(records[0]["content_digest"], digest(receipt))
        self.assertEqual(records[0]["candidate_sha"], candidate.candidate_sha)
        self.assertEqual(records[0]["result"], "PASS")

    def test_unreached_function_is_counted_and_routes_to_rework(self):
        self.configure()
        candidate = self.implemented(GOOD + "\ndef never_called():\n    return 'unused'\n")
        self.assertEqual(pl.green(self.ctx, self.ex).state, "REWORK_REQUIRED")
        report = pl._artifact(self.ctx, f"coverage_{candidate.candidate_sha}.json")["report"]
        self.assertEqual(report["status"], "FAIL")
        self.assertLess(len(report["covered_lines"]), len(report["executable_lines"]))

    def test_critical_remains_blocked_until_threat_model_producer(self):
        self.configure("critical")
        before = self.h.book.store.snapshot().files.copy()
        with self.assertRaisesRegex(PipelineError, "no accredited evidence producer.*threat_model"):
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertEqual(self.h.book.store.snapshot().files, before)

    def test_coverage_requires_exact_source_scope_and_no_dependencies(self):
        for key, update in (("scope", {"write": self.h.spec["scope"]["write"] + ["another.py"], "read": []}),
                            ("dependencies", ["unreviewed-library"])):
            with self.subTest(key=key):
                self.configure()
                old = self.h.spec[key]
                self.h.spec[key] = update
                self.h.auth = self.h.authorization("C" * 32)
                with self.assertRaises(PipelineError):
                    pl.authorize(self.ctx, self.h.auth, NOW)
                self.assertIsNone(self.h.book.active_task())
                self.h.spec[key] = old

    def test_coverage_threshold_bound_to_authorization(self):
        self.configure(threshold=80)
        original = scope_fingerprint(self.h.spec)
        self.h.spec["coverage_contract"]["minimum_percent"] = 100
        self.assertNotEqual(scope_fingerprint(self.h.spec), original)
        with self.assertRaisesRegex(Exception, "spec_digest"):
            pl.authorize(self.ctx, self.h.auth, NOW)
        self.assertIsNone(self.h.book.active_task())

    def test_nonempty_package_init_not_omitted_from_coverage(self):
        self.configure()
        self.implemented(extra={"factory_pilot/__init__.py": "x = 1\n"})
        with self.assertRaisesRegex(PipelineError, "cannot omit package initialization"):
            pl.green(self.ctx, self.ex)
        self.assertEqual(pl._load(self.ctx).state, "IMPLEMENTED")

    def test_receipt_rejects_modified_counts_source_and_case_union(self):
        report = self.ex.coverage(GOOD.encode(), ORACLE, CONTRACT, PATH)
        for mutate in (
            lambda r: r.update(source_sha256="0" * 64),
            lambda r: r.update(covered_lines=[]),
            lambda r: r.update(executable_lines=r["executable_lines"][1:]),
            lambda r: r.update(status="FAIL"),
            lambda r: r["cases"][0].update(id="T-999"),
            lambda r: r["cases"][0].update(covered_bitmap="gg"),
            lambda r: r["cases"][0].update(covered_bitmap=""),
            lambda r: r.update(schema_version="factory.coverage/v1"),
            lambda r: r.update(minimum_percent=80),
        ):
            modified = copy.deepcopy(report)
            mutate(modified)
            with self.assertRaises(ExecError):
                validate_report(modified, GOOD.encode(), ORACLE, CONTRACT, PATH)
        with self.assertRaises(ExecError):
            validate_report(report, GOOD.encode() + b"\n", ORACLE, CONTRACT, PATH)

    def test_rejects_trace_and_output_manipulation_syntax(self):
        for source in (
            "import sys\ndef f(x): return x\n",
            "def f(x): return x.__class__\n",
            "def f(x): return getattr(x, '__class__')\n",
            "def f(x): return '{0.__class__}'.format(x)\n",
            "def f(x): return globals()\n",
            "def f(x): return print(x)\n",
            "def f(x): return open('report.json', 'w')\n",
            "def f(x): return eval(x)\n",
            "def f(x):\n    len = x\n    return len\n",
            "def f(x=1): return x\n",
            "def f(x):\n    def nested(): return x\n    return nested()\n",
        ):
            with self.subTest(source=source), self.assertRaises(CoverageRefused):
                prepare(source.encode(), "f")

    def test_dead_body_lines_not_credited(self):
        report = self.ex.coverage((GOOD + "\ndef never_called():\n    return 'unused'\n").encode(),
                                  ORACLE, CONTRACT, PATH)
        self.assertEqual(report["status"], "FAIL")
        self.assertNotIn(max(report["executable_lines"]), report["covered_lines"])

    def test_malformed_worker_response_never_passes(self):
        with patch("factory_exec.line_coverage._candidate_response", return_value={"status":"PASS"}):
            with self.assertRaises(ExecError):
                self.ex.coverage(GOOD.encode(), ORACLE, CONTRACT, PATH)

    def test_oracle_expectation_mismatch_never_passes(self):
        wrong = copy.deepcopy(ORACLE)
        wrong["cases"][0]["expect"] = {"return":"wrong"}
        with self.assertRaises(ExecError):
            self.ex.coverage(GOOD.encode(), wrong, CONTRACT, PATH)

    def test_registration_adds_only_supervisor_execution_controls(self):
        reg = registered_task("sandbox", "email-normalization")
        spec = copy.deepcopy(reg.spec)
        spec["spec_id"] = "SBX-0006"
        spec["source_issue"]["number"] = 6
        proposal = {"spec":spec, "spec_digest":digest(spec), "definition_of_ready":["Review exact scope."],
                    "definition_of_done":["All acceptance cases pass."]}
        kwargs = dict(expected_issue=6, expected_base=spec["base_sha"], test_module=ORACLE["module"],
                      test_function="normalize_email", oracle_mode="new_function")
        result = prepare_registration("sandbox", "email-normalization", "new-task", proposal, **kwargs)
        self.assertNotEqual(result["spec_digest"], proposal["spec_digest"])
        self.assertEqual(result["specification"]["oracle_target"]["mode"], "new_function")
        self.assertNotIn("oracle_target", proposal["spec"])
        bad = {**spec, "oracle_target": result["specification"]["oracle_target"]}
        with self.assertRaisesRegex(PipelineError, "cannot originate"):
            prepare_registration("sandbox", "email-normalization", "new-task",
                                 {**proposal, "spec":bad, "spec_digest":digest(bad)}, **kwargs)


    def test_docstring_does_not_reduce_measured_coverage(self):
        for source, expected in (
            ('def f(x):\n    "Documentation."\n    return x\n', [3]),
            ('def f(x):\n    """Documentation\n    on multiple lines."""\n    return x\n', [4]),
            ('def f(x):\n    "Documentation."; return x\n', [2]),
            ('def f(x): "Documentation."; return x\n', [1]),
            ('def f(x):\n    return x\n\ndef helper():\n    "Only documentation."\n', [2]),
        ):
            with self.subTest(source=source):
                report = measure(source.encode(), "f", {"args": [7]})
                self.assertEqual(report["response"], {"outcome": "return", "value": 7})
                self.assertEqual(report["executable_lines"], expected)
                self.assertEqual(report["covered_lines"], expected)

    def test_docstring_does_not_hide_unreachable_real_statements(self):
        source = b'def f(x):\n    "Documentation."\n    return x\n    x = 9\n'
        report = measure(source, "f", {"args": [7]})
        self.assertEqual(report["executable_lines"], [3, 4])
        self.assertEqual(report["covered_lines"], [3])
        # A string expression later in the function is not a docstring.
        source = b'def f(x):\n    x = x + 1\n    "Not documentation."\n    return x\n'
        self.assertIn(3, prepare(source, "f")[2])

    def test_documented_business_module_reaches_green(self):
        self.configure()
        original = GOOD.splitlines(keepends=True)
        self.assertTrue(original[0].startswith("def "))
        source = original[0] + '    """Normalize an email."""\n' + "".join(original[1:])
        candidate = self.implemented(source)
        self.assertEqual(pl.green(self.ctx, self.ex).state, "GREEN_VERIFIED")
        report = pl._artifact(self.ctx, f"coverage_{candidate.candidate_sha}.json")["report"]
        self.assertNotIn(2, report["executable_lines"])
        self.assertEqual(report["covered_lines"], report["executable_lines"])

    def test_bitmap_exact_roundtrip_and_canonical_encoding(self):
        total = [1, 3, 5, 11, 12, 21, 28, 99, 123]
        self.assertEqual(encode_hits(total, [1, 99, 123]), "8101")
        for hits in ([], [3], [1, 99, 123], total):
            self.assertEqual(decode_hits(total, encode_hits(total, hits)), hits)
        for malformed in ("8102", "8103", "810001", "81", "8A01", " 101", "zz01", "", 8101, None):
            with self.subTest(bitmap=malformed), self.assertRaises(ExecError):
                decode_hits(total, malformed)
        for hits in ([1234], [3, 1], [1, 1], [True]):
            with self.subTest(hits=hits), self.assertRaises(ExecError):
                encode_hits(total, hits)

    def test_valid_bitmap_with_wrong_union_is_rejected(self):
        report = self.ex.coverage(GOOD.encode(), ORACLE, CONTRACT, PATH)
        for row in report["cases"]:
            row["covered_bitmap"] = encode_hits(report["executable_lines"], [])
        with self.assertRaisesRegex(ExecError, "case union mismatch"):
            validate_report(report, GOOD.encode(), ORACLE, CONTRACT, PATH)

    def test_maximum_case_and_line_count_receipt_fits_ledger(self):
        # Real trace over maximum supported body size. Replay the deterministic
        # worker result for the stress fixture, not 200 extra subprocesses.
        source = ("def f(x):\n" + "    x += 1\n" * (MAX_LINES - 1) + "    return x\n").encode()
        measured = measure(source, "f", {"args": [0]})
        self.assertEqual(len(measured["executable_lines"]), MAX_LINES)
        self.assertEqual(measured["executable_lines"], measured["covered_lines"])
        oracle = {"schema_version": "factory.oracle-tests/v1", "language": "python",
                  "module": "stress", "cases": [
                      {"id": f"T-{i+1}", "criterion": "AC-1", "function": "f", "args": [0],
                       "expect": {"return": MAX_LINES - 1}} for i in range(MAX_CASES)]}
        box = FakeSandbox({})
        try:
            with patch("factory_exec.line_coverage._candidate_response", return_value=measured) as worker:
                report = measure_coverage(box, source, oracle, CONTRACT, "stress.py", python=sys.executable)
            self.assertEqual(worker.call_count, MAX_CASES)
        finally:
            box.dir.cleanup()
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(len(report["cases"]), MAX_CASES)
        for row in report["cases"]:
            self.assertEqual(decode_hits(report["executable_lines"], row["covered_bitmap"]),
                             measured["covered_lines"])
        envelope = {"candidate_sha": "a" * 40, "report": report}
        compact = len(canonical_bytes(envelope) + b"\n")
        legacy = copy.deepcopy(envelope)
        legacy["report"]["schema_version"] = "factory.coverage/v1"
        for row in legacy["report"]["cases"]:
            row["covered_lines"] = decode_hits(report["executable_lines"], row.pop("covered_bitmap"))
        expanded = len(canonical_bytes(legacy) + b"\n")
        self.assertGreater(expanded, MAX_FILE)
        self.assertLess(compact, MAX_FILE // 4)
        print(f"FIX17_MAX_RECEIPT_BYTES compact={compact} expanded={expanded} limit={MAX_FILE}", flush=True)

    def test_receipt_size_guard_remains_fail_closed(self):
        report = self.ex.coverage(GOOD.encode(), ORACLE, CONTRACT, PATH)
        with patch("factory_exec.line_coverage.MAX_FILE", 1):
            with self.assertRaisesRegex(ExecError, "exceeds ledger limit"):
                validate_report(report, GOOD.encode(), ORACLE, CONTRACT, PATH)


class HostedCoverageTests(unittest.TestCase):
    def test_real_isolated_executor_measures_source_not_candidate_reports(self):
        reason = sbx.available()
        if reason:
            if os.environ.get("FACTORY_REQUIRE_SANDBOX") == "1":
                self.fail(reason)
            self.skipTest(reason)
        report = PilotExecutor("python-unittest").coverage(GOOD.encode(), ORACLE, CONTRACT, PATH)
        self.assertEqual(report["status"], "PASS")
        self.assertEqual(report["covered_lines"], report["executable_lines"])
